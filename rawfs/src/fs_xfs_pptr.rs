//! Parent pointers (`XFS_SB_FEAT_INCOMPAT_PARENT`).
//!
//! On such a volume every name of an inode (but the root's) has a parent
//! pointer in the inode's attribute fork: an attribute in the private
//! "parent" namespace (`XFS_ATTR_PARENT`, flag bit 3) whose name is the
//! directory entry's name and whose 12-byte value is `struct xfs_parent_rec`:
//! the parent's inode number and its generation (`di_gen`), both big endian.
//! The hash of the attribute (kept in the leaf entries and in the node
//! blocks above them) is the hash of the entry name in the directory
//! (`xfs_dir2_hashname`, folded for ascii-ci volumes) XORed with both halves
//! of the parent's inode number, so that two names of one file in different
//! folders do not collide (`xfs_parent_hashval`).
//!
//! The kernel changes the pointers with logged attribute intents
//! (`XFS_LI_ATTRI`, `XFS_LI_ATTRD`, the `XFS_SB_FEAT_INCOMPAT_LOG_XATTRS`
//! log feature) so that a name and its pointer change together after a
//! crash. This writer keeps both changes in one transaction of buffer items
//! (the directory block and the attribute fork of the child are in the same
//! log record set), which gives the same guarantee: a power cut leaves both
//! or neither, and the kernel's recovery replays buffers. A log that holds
//! attribute intents written by the kernel is replayed here when every
//! intent has its done item, as with the other intent types (see
//! `fs_xfs_recover.rs`).
//!
//! The pointers are kept on create, link, unlink and rename. They are not
//! part of the attribute list a user sees or changes.

use super::Vol;
use super::attr::{ATTR_PARENT, Attr};
use super::attrw::dfork_need;
use super::inode::*;
use super::util::*;
use super::XfsFs;
use crate::fs_core::{FsError, Result};

/// Bytes of the value of a parent pointer (`struct xfs_parent_rec`).
pub const REC_LEN: usize = 12;

/// The attribute hash of a parent pointer: the directory-entry hash of
/// the name, XORed with the two halves of the parent's inode number.
pub fn parent_hash(ci: bool, name: &[u8], parent: u64) -> u32 {
    let h = if ci { da_hash_ci(name) } else { da_hash(name) };
    h ^ (parent >> 32) as u32 ^ parent as u32
}

/// The hash a leaf entry of this attribute carries.
pub fn attr_hash(ci: bool, a: &Attr) -> u32 {
    if a.ns & ATTR_PARENT != 0 && a.value.len() == REC_LEN {
        parent_hash(ci, &a.name, be64(&a.value, 0))
    } else {
        da_hash(&a.name)
    }
}

/// Whether the attribute is the pointer of `name` in folder `parent`.
fn is_pointer(a: &Attr, parent: u64, name: &[u8]) -> bool {
    a.ns & ATTR_PARENT != 0
        && a.name == name
        && a.value.len() == REC_LEN
        && be64(&a.value, 0) == parent
}

/// Bytes of the shortform attribute fork a parent pointer takes, rounded
/// to the 8 bytes the fork boundary moves by.
pub fn pointer_room(name_len: usize) -> usize {
    (3 + name_len + REC_LEN).next_multiple_of(8)
}

impl Vol {
    /// Brings the data fork of `i` to a size that leaves `need` bytes for
    /// an attribute fork: a block map root is pushed down into a block, a
    /// short-form folder becomes a block folder. Forks that cannot shrink
    /// (a short symlink, a device number) are refused.
    pub fn attr_room(&mut self, i: &mut Inode, need: usize) -> Result<()> {
        let literal = i.literal_size();
        if dfork_need(i).next_multiple_of(8) + need <= literal {
            return Ok(());
        }
        let keep = literal.saturating_sub(need) / 8 * 8;
        if keep < 8 {
            return Err(FsError::WriteRefused(
                "the inode has no room for an attribute fork".into(),
            ));
        }
        match i.format() {
            FMT_EXTENTS | FMT_BTREE => {
                let map = self.fork_map(i, false)?;
                if i.format() == FMT_BTREE {
                    self.free_bmbt(i, false)?;
                }
                i.dfork_mut().fill(0);
                i.set_format(FMT_EXTENTS);
                i.set_nextents(0);
                if i.has_attr_fork() {
                    i.afork_mut().fill(0);
                }
                i.set_forkoff_bytes(keep);
                i.afork_mut().fill(0);
                i.set_aformat(FMT_EXTENTS);
                i.set_anextents(0);
                self.store_map(i, &map, false)
            }
            FMT_LOCAL if i.is_dir() => {
                self.dir_relayout(i, keep)?;
                if dfork_need(i).next_multiple_of(8) + need > literal {
                    return Err(FsError::WriteRefused(
                        "the folder leaves no room for an attribute fork".into(),
                    ));
                }
                Ok(())
            }
            _ => Err(FsError::WriteRefused(
                "the inode data leaves no room for the parent pointer; make a copy of the file"
                    .into(),
            )),
        }
    }

    /// Changes the parent pointers of `i` in memory (the caller writes the
    /// inode back): drops the pointer of `old` = (folder, name) and adds
    /// the one of `new`. Does nothing on a volume without parent pointers.
    pub fn pptr_change(
        &mut self,
        i: &mut Inode,
        old: Option<(u64, &[u8])>,
        new: Option<(u64, &[u8])>,
    ) -> Result<()> {
        if !self.sb.has_parent() {
            return Ok(());
        }
        let mut all = self.attrs_all(i)?;
        let before = all.clone();
        if let Some((p, n)) = old {
            all.retain(|a| !is_pointer(a, p, n));
        }
        if let Some((p, n)) = new {
            all.retain(|a| !is_pointer(a, p, n));
            let gen_of_parent = self.read_inode(p)?.generation();
            let mut rec = vec![0u8; REC_LEN];
            put64(&mut rec, 0, p);
            put32(&mut rec, 8, gen_of_parent);
            all.push(Attr {
                ns: ATTR_PARENT,
                name: n.to_vec(),
                value: rec,
            });
        }
        if all == before {
            return Ok(());
        }
        self.attr_store(i, all)
    }

    /// Whether a local (short) symlink of `target` bytes still leaves room
    /// for the parent pointer of an entry called `name_len` bytes long.
    pub fn local_link_fits(&self, i: &Inode, target: usize, name_len: usize) -> bool {
        if target > i.dfork_size() {
            return false;
        }
        !self.sb.has_parent()
            || target.next_multiple_of(8) + pointer_room(name_len) <= i.literal_size()
    }
}

impl XfsFs {
    /// Moves the parent pointer of `child` from (folder, name) `old` to
    /// `new` (either may be absent), as part of the open transaction.
    pub(super) fn pptr_update(
        &mut self,
        child: u64,
        old: Option<(u64, &[u8])>,
        new: Option<(u64, &[u8])>,
    ) -> Result<()> {
        if !self.vol.sb.has_parent() {
            return Ok(());
        }
        let mut i = self.vol.read_inode(child)?;
        let had = i.raw.clone();
        self.vol.pptr_change(&mut i, old, new)?;
        if i.raw != had {
            i.touch_changed();
            self.vol.iput(&i)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::attrw;
    use super::*;

    #[test]
    fn hash_mixes_both_halves_of_the_parent_inode() {
        let name = b"file";
        let base = da_hash(name);
        assert_eq!(parent_hash(false, name, 0), base);
        assert_eq!(parent_hash(false, name, 0x0000_0000_0000_0080), base ^ 0x80);
        // The two 32-bit halves are folded together.
        assert_eq!(
            parent_hash(false, name, 0x0000_0003_0000_0005),
            base ^ 3 ^ 5
        );
        assert_eq!(parent_hash(false, name, 0x0000_0007_0000_0007), base);
    }

    #[test]
    fn ascii_ci_hash_ignores_the_case_of_the_name() {
        assert_eq!(
            parent_hash(true, b"FiLe", 99),
            parent_hash(true, b"file", 99)
        );
        assert_ne!(
            parent_hash(false, b"FiLe", 99),
            parent_hash(false, b"file", 99)
        );
    }

    #[test]
    fn only_parent_attributes_use_the_pointer_hash() {
        let mut rec = vec![0u8; REC_LEN];
        rec[7] = 9;
        let user = Attr {
            ns: 0,
            name: b"x".to_vec(),
            value: rec.clone(),
        };
        let ptr = Attr {
            ns: ATTR_PARENT,
            name: b"x".to_vec(),
            value: rec,
        };
        assert_eq!(attr_hash(false, &user), da_hash(b"x"));
        assert_eq!(attr_hash(false, &ptr), da_hash(b"x") ^ 9);
    }

    #[test]
    fn a_pointer_is_found_by_folder_and_name() {
        let mut rec = vec![0u8; REC_LEN];
        put64(&mut rec, 0, 128);
        put32(&mut rec, 8, 7);
        let a = Attr {
            ns: ATTR_PARENT,
            name: b"n".to_vec(),
            value: rec,
        };
        assert!(is_pointer(&a, 128, b"n"));
        assert!(!is_pointer(&a, 129, b"n"));
        assert!(!is_pointer(&a, 128, b"m"));
    }

    #[test]
    fn pointer_room_is_the_shortform_entry_rounded() {
        // 3 header bytes, the name and the 12-byte record.
        assert_eq!(pointer_room(1), 16);
        assert_eq!(pointer_room(10), 32);
        assert_eq!(pointer_room(255), 272);
    }

    #[test]
    fn attr_room_helper_matches_the_entry_size() {
        let a = Attr {
            ns: ATTR_PARENT,
            name: vec![b'a'; 10],
            value: vec![0; REC_LEN],
        };
        assert_eq!(attrw::min_attr_room(&[a]), 32);
    }
}
