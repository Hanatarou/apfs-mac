//! Logged attribute intents (`XFS_LI_ATTRI`, `XFS_LI_ATTRD`): recovery of
//! the extended-attribute operations a crash left unfinished.
//!
//! The kernel (`xfs_attr_item.c`, `xfs_attr.c`) logs an ATTRI item before it
//! changes an attribute fork when the `LOG_XATTRS` log feature is on (and for
//! every parent pointer change of a `parent` volume), changes the fork in
//! several small transactions (`xfs_attr_set_iter`), and logs an ATTRD item
//! when the whole operation is done. An ATTRI without its ATTRD is redone at
//! mount, after pass 2 of the log replay, in log order, each in its own
//! transaction (`xfs_attr_recover_work`).
//!
//! The recovery does not log how far the operation got. It rebuilds the
//! operation from the item alone, with `XFS_DA_OP_RECOVERY | OKNOENT |
//! LOGGED` set, and starts it at the first state of its kind:
//!
//! * set, replace, parent pointer set or replace on an inode that has an
//!   attribute fork: `xfs_attr_init_replace_state` (`REPLACE | ADDNAME`; as
//!   the operation is logged, the format's `*_REMOVE` state, then the add);
//!   with no fork: `xfs_attr_init_add_state` (nothing to remove);
//! * remove, parent pointer remove: `xfs_attr_init_remove_state`.
//!
//! A missing entry is not an error (`OKNOENT`), so every operation is
//! idempotent: removing what is gone does nothing, and setting what is there
//! replaces it. Because of that, the result of the state machine does not
//! depend on the state the crash interrupted, and it is described by the
//! list of entries alone:
//!
//! | `XFS_DAS_*` state (shortform, leaf, node)                   | what is on disk after the cut                     | redo gives |
//! |-------------------------------------------------------------|---------------------------------------------------|------------|
//! | `SF_ADD`, `SF_REMOVE`                                        | fork unchanged (one transaction)                  | the entry set / gone |
//! | `LEAF_ADD`, `LEAF_REMOVE`, `NODE_ADD`, `NODE_REMOVE`         | fork unchanged or entry added/removed             | same |
//! | `LEAF_SET_RMT`, `LEAF_ALLOC_RMT`, `NODE_SET_RMT`, `NODE_ALLOC_RMT` | new entry `INCOMPLETE` (remote blocks being written) | the entry set, the half written one is dropped |
//! | `LEAF_REPLACE`, `NODE_REPLACE`                               | old and new entries, new one possibly `INCOMPLETE` | the new value only |
//! | `LEAF_REMOVE_OLD`, `NODE_REMOVE_OLD`                         | old entry marked `INCOMPLETE` (flag flip)         | the new value only |
//! | `LEAF_REMOVE_RMT`, `NODE_REMOVE_RMT`                         | old entry `INCOMPLETE`, its remote blocks being freed | the new value only |
//! | `LEAF_REMOVE_ATTR`, `NODE_REMOVE_ATTR`                       | old entry being removed, leaf shrink pending      | the new value only |
//! | `DONE`                                                       | complete                                          | no change |
//!
//! Entries flagged `XFS_ATTR_INCOMPLETE` are transient by definition: the
//! reader of this engine never shows them (`parse_leaf` skips them) and the
//! writer (`attr_store`) rewrites the whole fork from the list of complete
//! entries in the smallest form that holds it (shortform, one leaf, node
//! over leaves, values that do not fit in remote blocks), freeing every
//! block of the old fork, so the half written remote blocks, the
//! `INCOMPLETE` entries and the node/leaf shrink the kernel would still have
//! to do all end up where the kernel's end result is (an attribute fork with
//! exactly the complete entries, and nothing left over). The entries are
//! identified as the kernel's `xfs_attr_match` does: same namespace bits
//! (root, secure, parent) and name; for parent pointers also the same value
//! (the parent record), so one inode may keep one pointer per name and folder.
//!
//! Replace of a parent pointer (`PPTR_REPLACE`) removes the entry with the old
//! name and old record, then sets the new name and (same length) new record
//! (`xfs_attr_update_pptr_replace_args`).
//!
//! The recovery is crash safe: the home blocks of the replayed transactions
//! are written first, then all intents of the log are applied in ONE
//! transaction of the engine (logged, then written home), and only its commit
//! writes the unmount record that makes the log clean. A cut before that
//! leaves the old records and the intents in the log, and the next recovery
//! does it all again (the replay skips blocks that are newer, the intents are
//! idempotent).
//!
//! What is refused (the kernel refuses it too, `-EFSCORRUPTED`, and the mount
//! fails): a format of another size, an operation or filter the volume does
//! not allow, bad names or values, a wrong number or size of regions, an inode
//! that is not in use, or a parent pointer whose inode generation is not the
//! logged one.

use std::collections::BTreeMap;

use super::Vol;
use super::attr::{ATTR_INCOMPLETE, ATTR_NS_MASK, ATTR_PARENT, ATTR_ROOT, ATTR_SECURE, Attr};
use super::util::*;
use crate::fs_core::{FsError, Result};

pub const OP_SET: u8 = 1;
pub const OP_REMOVE: u8 = 2;
pub const OP_REPLACE: u8 = 3;
pub const OP_PPTR_SET: u8 = 4;
pub const OP_PPTR_REMOVE: u8 = 5;
pub const OP_PPTR_REPLACE: u8 = 6;

/// Bytes of `struct xfs_attri_log_format`.
pub const FORMAT_LEN: usize = 40;
/// Bytes of a parent record (`struct xfs_parent_rec`).
const PARENT_REC: usize = 12;
/// `XATTR_NAME_MAX`.
const NAME_MAX: usize = 255;
/// `XATTR_SIZE_MAX`.
const VALUE_MAX: usize = 65536;

/// One unfinished attribute operation, as the log holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrIntent {
    /// The identifier its ATTRD names.
    pub id: u64,
    pub ino: u64,
    /// Generation of the inode (parent pointer operations only).
    pub igen: u32,
    pub op: u8,
    /// Namespace bits (root, secure, parent).
    pub ns: u8,
    pub name: Vec<u8>,
    pub new_name: Vec<u8>,
    pub value: Vec<u8>,
    pub new_value: Vec<u8>,
}

/// `xlog_calc_iovec_len`: the length a region of `len` bytes has in the log.
fn iovec_len(len: usize) -> usize {
    len.next_multiple_of(4)
}

fn bad(what: &str) -> FsError {
    FsError::Corrupt(format!("bad attribute intent in the log: {what}"))
}

/// `xfs_attr_namecheck`: names have no NUL; those of parent pointers are also
/// valid directory entry names (no slash).
fn name_ok(parent: bool, name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MAX
        && !name.contains(&0)
        && !(parent && name.contains(&b'/'))
}

/// Takes the region `*at` of `regions` as a value of `len` bytes.
fn take(regions: &[Vec<u8>], at: &mut usize, len: usize) -> Result<Vec<u8>> {
    let r = regions.get(*at).ok_or_else(|| bad("a region is missing"))?;
    if r.len() != iovec_len(len) {
        return Err(bad("a region has the wrong size"));
    }
    *at += 1;
    Ok(r[..len].to_vec())
}

/// Parses and validates an ATTRI item (`xfs_attri_validate`,
/// `xlog_recover_attri_commit_pass2`): `f` is its format region, `regions`
/// the ones that follow in the item. `logged_xattrs` and `parent` say what the
/// volume allows (`xfs_is_using_logged_xattrs`, `xfs_has_parent`).
pub fn parse(f: &[u8], regions: &[Vec<u8>], logged_xattrs: bool, parent: bool) -> Result<AttrIntent> {
    if f.len() != FORMAT_LEN {
        return Err(bad("the format has the wrong size"));
    }
    let igen = le32(f, 4);
    let id = le64(f, 8);
    let ino = le64(f, 16);
    let op_flags = le32(f, 24);
    let name_len = le32(f, 28);
    let value_len = le32(f, 32) as usize;
    let filter = le32(f, 36);
    if op_flags & !0xFF != 0 {
        return Err(bad("flags beside the operation"));
    }
    let known = u32::from(ATTR_ROOT | ATTR_SECURE | ATTR_PARENT | ATTR_INCOMPLETE);
    if filter & !known != 0 {
        return Err(bad("unknown filter bits"));
    }
    let ns = (filter as u8) & ATTR_NS_MASK;
    if ns.count_ones() > 1 {
        return Err(bad("more than one namespace"));
    }
    let op = op_flags as u8;
    let is_parent = ns & ATTR_PARENT != 0;
    let nlen = |n: usize| (1..=NAME_MAX).contains(&n);
    let (n, nn, vlen, nvlen, total) = match op {
        OP_PPTR_SET | OP_PPTR_REMOVE => {
            if !parent || value_len != PARENT_REC || !nlen(name_len as usize) || !is_parent {
                return Err(bad("not a valid parent pointer operation"));
            }
            (name_len as usize, 0, value_len, 0, 3)
        }
        OP_SET | OP_REPLACE => {
            if !logged_xattrs || value_len > VALUE_MAX || !nlen(name_len as usize) {
                return Err(bad("not a valid set operation"));
            }
            (name_len as usize, 0, value_len, 0, 2 + usize::from(value_len != 0))
        }
        OP_REMOVE => {
            if !logged_xattrs || value_len != 0 || !nlen(name_len as usize) {
                return Err(bad("not a valid remove operation"));
            }
            (name_len as usize, 0, 0, 0, 2)
        }
        OP_PPTR_REPLACE => {
            let (old, new) = ((name_len & 0xFFFF) as usize, (name_len >> 16) as usize);
            if !parent || !nlen(old) || !nlen(new) || value_len != PARENT_REC || !is_parent {
                return Err(bad("not a valid parent pointer replace"));
            }
            (old, new, value_len, value_len, 5)
        }
        _ => return Err(bad("unknown operation")),
    };
    if regions.len() + 1 != total {
        return Err(bad("wrong number of regions"));
    }
    let mut at = 0;
    let name = take(regions, &mut at, n)?;
    let new_name = if nn > 0 {
        take(regions, &mut at, nn)?
    } else {
        Vec::new()
    };
    let value = if vlen > 0 {
        take(regions, &mut at, vlen)?
    } else {
        Vec::new()
    };
    let new_value = if nvlen > 0 {
        take(regions, &mut at, nvlen)?
    } else {
        Vec::new()
    };
    if at != regions.len() {
        return Err(bad("wrong number of regions"));
    }
    if !name_ok(is_parent, &name) || (nn > 0 && !name_ok(is_parent, &new_name)) {
        return Err(bad("a name is not valid"));
    }
    // `xfs_parent_valuecheck`: the record names a parent inode.
    for v in [&value, &new_value] {
        if is_parent && !v.is_empty() && (v.len() != PARENT_REC || be64(v, 0) == 0) {
            return Err(bad("a parent record without a parent"));
        }
    }
    if ino == 0 {
        return Err(bad("no inode"));
    }
    Ok(AttrIntent {
        id,
        ino,
        igen,
        op,
        ns,
        name,
        new_name,
        value,
        new_value,
    })
}

/// The regions of an ATTRI item for `it` (the inverse of `parse`): the format,
/// then name, new name, value and new value, each padded to four bytes.
/// Support for the tests, which put intents into a log.
pub fn encode_item(it: &AttrIntent) -> Vec<Vec<u8>> {
    let pad = |v: &[u8]| {
        let mut r = v.to_vec();
        r.resize(iovec_len(v.len()), 0);
        r
    };
    let mut regs: Vec<Vec<u8>> = vec![Vec::new(), pad(&it.name)];
    if !it.new_name.is_empty() {
        regs.push(pad(&it.new_name));
    }
    if !it.value.is_empty() {
        regs.push(pad(&it.value));
    }
    if !it.new_value.is_empty() {
        regs.push(pad(&it.new_value));
    }
    let mut f = vec![0u8; FORMAT_LEN];
    f[0..2].copy_from_slice(&0x1246u16.to_le_bytes());
    f[2..4].copy_from_slice(&(regs.len() as u16).to_le_bytes());
    f[4..8].copy_from_slice(&it.igen.to_le_bytes());
    f[8..16].copy_from_slice(&it.id.to_le_bytes());
    f[16..24].copy_from_slice(&it.ino.to_le_bytes());
    f[24..28].copy_from_slice(&u32::from(it.op).to_le_bytes());
    let name_len = if it.op == OP_PPTR_REPLACE {
        ((it.new_name.len() as u32) << 16) | it.name.len() as u32
    } else {
        it.name.len() as u32
    };
    f[28..32].copy_from_slice(&name_len.to_le_bytes());
    f[32..36].copy_from_slice(&(it.value.len() as u32).to_le_bytes());
    f[36..40].copy_from_slice(&u32::from(it.ns).to_le_bytes());
    regs[0] = f;
    regs
}

/// The regions of the ATTRD item that finishes the ATTRI `id`.
pub fn encode_done(id: u64) -> Vec<Vec<u8>> {
    let mut f = vec![0u8; 16];
    f[0..2].copy_from_slice(&0x1247u16.to_le_bytes());
    f[2..4].copy_from_slice(&1u16.to_le_bytes());
    f[8..16].copy_from_slice(&id.to_le_bytes());
    vec![f]
}

impl AttrIntent {
    /// Whether this operation names parent pointers (matched by name and
    /// record, not by name alone).
    fn is_pptr(&self) -> bool {
        matches!(self.op, OP_PPTR_SET | OP_PPTR_REMOVE | OP_PPTR_REPLACE)
    }

    /// `xfs_attr_match`: the entry `a` is the one the operation names, under
    /// `name` (and the record `value` for a parent pointer).
    fn matches(&self, a: &Attr, name: &[u8], value: &[u8]) -> bool {
        a.ns & ATTR_NS_MASK == self.ns
            && a.name == name
            && (!self.is_pptr() || a.value == value)
    }

    /// Runs the operation on the list of complete entries of the inode, the
    /// way `xfs_attr_set_iter` leaves them from its first state of the
    /// recovery on (see the table in the module documentation).
    pub fn apply(&self, list: &mut Vec<Attr>) {
        let drop_old = |list: &mut Vec<Attr>, name: &[u8], value: &[u8]| {
            list.retain(|a| !self.matches(a, name, value));
        };
        match self.op {
            OP_REMOVE | OP_PPTR_REMOVE => drop_old(list, &self.name, &self.value),
            OP_SET | OP_REPLACE | OP_PPTR_SET => {
                drop_old(list, &self.name, &self.value);
                list.push(Attr {
                    ns: self.ns,
                    name: self.name.clone(),
                    value: self.value.clone(),
                });
            }
            _ => {
                // PPTR_REPLACE: out with the old name and record, in with the
                // new ones.
                drop_old(list, &self.name, &self.value);
                drop_old(list, &self.new_name, &self.new_value);
                list.push(Attr {
                    ns: self.ns,
                    name: self.new_name.clone(),
                    value: self.new_value.clone(),
                });
            }
        }
    }
}

impl Vol {
    /// The attribute lists the pending intents leave, by inode number, read
    /// from the volume as it is now (the replay overlay included). The
    /// intents are applied in log order, so several on one inode add up.
    /// Fails like the kernel's recovery does on an inode that is not in use or
    /// whose generation is not the logged one (parent pointers).
    pub(super) fn attri_plan(&self, intents: &[AttrIntent]) -> Result<BTreeMap<u64, Vec<Attr>>> {
        let mut plan: BTreeMap<u64, Vec<Attr>> = BTreeMap::new();
        for it in intents {
            let ino = self.read_inode(it.ino)?;
            if ino.mode() == 0 {
                return Err(bad("the inode is not in use"));
            }
            if it.is_pptr() && ino.generation() != it.igen {
                return Err(bad("the inode generation is not the logged one"));
            }
            if !plan.contains_key(&it.ino) {
                let cur = self.attrs_all(&ino)?;
                plan.insert(it.ino, cur);
            }
            if let Some(list) = plan.get_mut(&it.ino) {
                it.apply(list);
            }
        }
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fmt(op: u32, name_len: u32, value_len: u32, filter: u32) -> Vec<u8> {
        let mut f = vec![0u8; FORMAT_LEN];
        f[0..2].copy_from_slice(&0x1246u16.to_le_bytes());
        f[2..4].copy_from_slice(&1u16.to_le_bytes());
        f[4..8].copy_from_slice(&7u32.to_le_bytes());
        f[8..16].copy_from_slice(&0x55u64.to_le_bytes());
        f[16..24].copy_from_slice(&131u64.to_le_bytes());
        f[24..28].copy_from_slice(&op.to_le_bytes());
        f[28..32].copy_from_slice(&name_len.to_le_bytes());
        f[32..36].copy_from_slice(&value_len.to_le_bytes());
        f[36..40].copy_from_slice(&filter.to_le_bytes());
        f
    }

    fn pad(v: &[u8]) -> Vec<u8> {
        let mut r = v.to_vec();
        r.resize(iovec_len(v.len()), 0);
        r
    }

    fn rec(p: u64) -> Vec<u8> {
        let mut r = vec![0u8; PARENT_REC];
        r[..8].copy_from_slice(&p.to_be_bytes());
        r[8..].copy_from_slice(&3u32.to_be_bytes());
        r
    }

    fn user(name: &str, v: &str) -> Attr {
        Attr {
            ns: 0,
            name: name.as_bytes().to_vec(),
            value: v.as_bytes().to_vec(),
        }
    }

    #[test]
    fn a_set_item_parses_and_regions_are_four_byte_padded() {
        let f = fmt(1, 3, 5, 0);
        let it = parse(&f, &[pad(b"abc"), pad(b"hello")], true, false).expect("set");
        assert_eq!((it.op, it.ino, it.id, it.igen), (OP_SET, 131, 0x55, 7));
        assert_eq!((it.name.as_slice(), it.value.as_slice()), (&b"abc"[..], &b"hello"[..]));
        // Unpadded or over-padded regions are refused, like the kernel does.
        assert!(parse(&f, &[b"abc".to_vec(), pad(b"hello")], true, false).is_err());
        assert!(parse(&f, &[pad(b"abc"), vec![0u8; 12]], true, false).is_err());
    }

    #[test]
    fn an_empty_value_set_has_two_regions_only() {
        let f = fmt(3, 1, 0, 2);
        let it = parse(&f, &[pad(b"x")], true, false).expect("replace");
        assert_eq!(it.ns, ATTR_ROOT);
        assert!(it.value.is_empty());
        assert!(parse(&f, &[pad(b"x"), pad(b"")], true, false).is_err());
    }

    #[test]
    fn logged_xattrs_and_parent_features_gate_the_operations() {
        let f = fmt(2, 1, 0, 0);
        assert!(parse(&f, &[pad(b"x")], false, false).is_err());
        assert!(parse(&f, &[pad(b"x")], true, false).is_ok());
        let f = fmt(4, 1, 12, 8);
        let regs = [pad(b"n"), pad(&rec(128))];
        assert!(parse(&f, &regs, true, false).is_err());
        assert!(parse(&f, &regs, true, true).is_ok());
        // A pointer without the parent filter bit is refused.
        assert!(parse(&fmt(4, 1, 12, 0), &regs, true, true).is_err());
    }

    #[test]
    fn bad_formats_are_refused() {
        assert!(parse(&fmt(1, 0, 0, 0), &[pad(b"")], true, false).is_err());
        assert!(parse(&fmt(1, 1, 0, 0x100), &[pad(b"x")], true, false).is_err());
        assert!(parse(&fmt(1, 1, 0, 6), &[pad(b"x")], true, false).is_err());
        assert!(parse(&fmt(0x101, 1, 0, 0), &[pad(b"x")], true, false).is_err());
        assert!(parse(&fmt(9, 1, 0, 0), &[pad(b"x")], true, false).is_err());
        assert!(parse(&fmt(1, 2, 0, 0), &[pad(b"a\0")], true, false).is_err());
        assert!(parse(&fmt(1, 3, 0, 0)[..39].to_vec(), &[pad(b"abc")], true, false).is_err());
    }

    #[test]
    fn a_pointer_replace_carries_two_names_and_two_records() {
        let f = fmt(6, (3 << 16) | 2, 12, 8);
        let regs = [pad(b"ab"), pad(b"xyz"), pad(&rec(128)), pad(&rec(160))];
        let it = parse(&f, &regs, true, true).expect("pptr replace");
        assert_eq!((it.name.as_slice(), it.new_name.as_slice()), (&b"ab"[..], &b"xyz"[..]));
        assert_eq!(be64(&it.new_value, 0), 160);
        let mut list = vec![Attr { ns: ATTR_PARENT, name: b"ab".to_vec(), value: rec(128) }];
        it.apply(&mut list);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, b"xyz");
        // The same operation twice (a second recovery) changes nothing more.
        let once = list.clone();
        it.apply(&mut list);
        assert_eq!(list, once);
    }

    #[test]
    fn encode_and_parse_agree() {
        for (op, ns, name, nn, v, nv) in [
            (OP_SET, 0u8, &b"user"[..], &b""[..], &b"value"[..], &b""[..]),
            (OP_REMOVE, 4, b"sec", b"", b"", b""),
            (OP_PPTR_REPLACE, 8, b"ab", b"cde", &[1u8; 12][..], &[2u8; 12][..]),
        ] {
            let it = AttrIntent {
                id: 9,
                ino: 77,
                igen: 5,
                op,
                ns,
                name: name.to_vec(),
                new_name: nn.to_vec(),
                value: v.to_vec(),
                new_value: nv.to_vec(),
            };
            let regs = encode_item(&it);
            let back = parse(&regs[0], &regs[1..], true, true).expect("round trip");
            assert_eq!(back, it);
        }
        assert_eq!(encode_done(3)[0].len(), 16);
    }

    #[test]
    fn set_replaces_and_remove_is_idempotent() {
        let set = parse(&fmt(1, 1, 2, 0), &[pad(b"k"), pad(b"vv")], true, false).expect("set");
        let mut l = vec![user("k", "old"), user("z", "z")];
        set.apply(&mut l);
        assert_eq!(l.len(), 2);
        assert!(l.contains(&user("k", "vv")));
        let rm = parse(&fmt(2, 1, 0, 0), &[pad(b"k")], true, false).expect("remove");
        rm.apply(&mut l);
        rm.apply(&mut l);
        assert_eq!(l, vec![user("z", "z")]);
        // Another namespace is another attribute.
        let root = parse(&fmt(2, 1, 0, 2), &[pad(b"z")], true, false).expect("remove root");
        root.apply(&mut l);
        assert_eq!(l.len(), 1);
    }

    #[test]
    fn pointers_of_one_name_in_two_folders_stay_apart() {
        let rm = parse(&fmt(5, 1, 12, 8), &[pad(b"n"), pad(&rec(128))], true, true).expect("rm");
        let mk = |p| Attr { ns: ATTR_PARENT, name: b"n".to_vec(), value: rec(p) };
        let mut l = vec![mk(128), mk(256)];
        rm.apply(&mut l);
        assert_eq!(l, vec![mk(256)]);
        let set = parse(&fmt(4, 1, 12, 8), &[pad(b"n"), pad(&rec(128))], true, true).expect("set");
        set.apply(&mut l);
        set.apply(&mut l);
        assert_eq!(l.len(), 2);
    }
}
