//! macOS access control lists as APFS and HFS+ store them (the extended
//! attribute `com.apple.system.Security`, a `kauth_filesec`: everything
//! big-endian) and their translation to and from POSIX ACLs.
//!
//! The two models differ: macOS ACLs are ordered lists of allow and deny
//! entries with inheritance, POSIX ACLs are classes (owner, named users,
//! group class, other) with a mask. The translation here keeps what a Linux
//! ACL says about who may read, write and execute, in the form macOS
//! evaluates it (checked on a real Mac with `sudo -u`, see
//! `tools/macos-sample/acl_access.sh`), and says when a macOS ACL holds more
//! than POSIX can express.
//!
//! Users and groups are named by GUID. macOS derives the GUID of a user or
//! group that its directory does not know from the number, which is what a
//! disk written elsewhere carries: `FFFFEEEE-DDDD-CCCC-BBBB-AAAA` plus the
//! user id in eight hex digits, and `ABCDEFAB-CDEF-ABCD-EFAB-CDEF` plus the
//! group id. Other GUIDs cannot be mapped to a number.

use crate::fs_core::{FsError, Result};

pub const MAGIC: u32 = 0x012c_c16d;
pub const PERMIT: u32 = 1;
pub const DENY: u32 = 2;
/// Entries that only record an access in the audit log (`KAUTH_ACE_AUDIT`)
/// or raise an alarm (`KAUTH_ACE_ALARM`); neither allows nor denies.
pub const AUDIT: u32 = 3;
pub const ALARM: u32 = 4;
const KINDMASK: u32 = 0xf;

pub const READ_DATA: u32 = 0x2;
pub const WRITE_DATA: u32 = 0x4;
pub const EXECUTE: u32 = 0x8;
pub const APPEND_DATA: u32 = 0x20;
pub const DELETE_CHILD: u32 = 0x40;
pub const READ_ATTR: u32 = 0x80;
pub const WRITE_ATTR: u32 = 0x100;
pub const READ_EXT: u32 = 0x200;
pub const WRITE_EXT: u32 = 0x400;
pub const READ_SEC: u32 = 0x800;
pub const DELETE: u32 = 0x10;
pub const WRITE_SEC: u32 = 0x1000;
pub const TAKE_OWNERSHIP: u32 = 0x2000;

/// `KAUTH_ACE_INHERITED`, and the two flags of audit and alarm entries.
pub const INHERITED: u32 = 0x10;
pub const AUDIT_SUCCESS: u32 = 0x200;
pub const AUDIT_FAILURE: u32 = 0x400;

pub const FILE_INHERIT: u32 = 0x20;
pub const DIR_INHERIT: u32 = 0x40;
pub const LIMIT_INHERIT: u32 = 0x80;
pub const ONLY_INHERIT: u32 = 0x100;
const INHERIT_ANY: u32 = FILE_INHERIT | DIR_INHERIT | LIMIT_INHERIT | ONLY_INHERIT;

const USER_PREFIX: [u8; 12] = [0xff, 0xff, 0xee, 0xee, 0xdd, 0xdd, 0xcc, 0xcc, 0xbb, 0xbb, 0xaa, 0xaa];
const GROUP_PREFIX: [u8; 12] = [0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef];

const TAG_USER_OBJ: u16 = 1;
const TAG_USER: u16 = 2;
const TAG_GROUP_OBJ: u16 = 4;
const TAG_GROUP: u16 = 8;
const TAG_MASK: u16 = 0x10;
const TAG_OTHER: u16 = 0x20;
const NO_ID: u32 = u32::MAX;

/// A user or a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    User(u32),
    Group(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ace {
    pub guid: [u8; 16],
    pub flags: u32,
    pub rights: u32,
}

impl Ace {
    pub fn kind(&self) -> u32 {
        self.flags & KINDMASK
    }
    pub fn who(&self) -> Option<Who> {
        who_of(&self.guid)
    }
}

/// A decoded `kauth_filesec`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Acl {
    pub owner: [u8; 16],
    pub group: [u8; 16],
    pub aces: Vec<Ace>,
}

fn bad(why: &str) -> FsError {
    FsError::Corrupt(format!("access control list: {why}"))
}

fn be32(v: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([v[at], v[at + 1], v[at + 2], v[at + 3]])
}

pub fn user_guid(uid: u32) -> [u8; 16] {
    let mut g = [0u8; 16];
    g[..12].copy_from_slice(&USER_PREFIX);
    g[12..].copy_from_slice(&uid.to_be_bytes());
    g
}

pub fn group_guid(gid: u32) -> [u8; 16] {
    let mut g = [0u8; 16];
    g[..12].copy_from_slice(&GROUP_PREFIX);
    g[12..].copy_from_slice(&gid.to_be_bytes());
    g
}

pub fn who_of(g: &[u8; 16]) -> Option<Who> {
    let n = u32::from_be_bytes([g[12], g[13], g[14], g[15]]);
    if g[..12] == USER_PREFIX {
        Some(Who::User(n))
    } else if g[..12] == GROUP_PREFIX {
        Some(Who::Group(n))
    } else {
        None
    }
}

pub fn decode(b: &[u8]) -> Result<Acl> {
    if b.len() < 44 || be32(b, 0) != MAGIC {
        return Err(bad("not a file security record"));
    }
    let n = be32(b, 36);
    // 0xffffffff is "no ACL" (an owner and group only)
    let n = if n == u32::MAX { 0 } else { n as usize };
    if n > 4096 || b.len() < 44 + 24 * n {
        return Err(bad("entries run past the record"));
    }
    let mut a = Acl::default();
    a.owner.copy_from_slice(&b[4..20]);
    a.group.copy_from_slice(&b[20..36]);
    for i in 0..n {
        let at = 44 + 24 * i;
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&b[at..at + 16]);
        a.aces.push(Ace {
            guid,
            flags: be32(b, at + 16),
            rights: be32(b, at + 20),
        });
    }
    Ok(a)
}

pub fn encode(a: &Acl) -> Vec<u8> {
    let mut o = Vec::with_capacity(44 + 24 * a.aces.len());
    o.extend_from_slice(&MAGIC.to_be_bytes());
    o.extend_from_slice(&a.owner);
    o.extend_from_slice(&a.group);
    o.extend_from_slice(&(a.aces.len() as u32).to_be_bytes());
    o.extend_from_slice(&0u32.to_be_bytes());
    for e in &a.aces {
        o.extend_from_slice(&e.guid);
        o.extend_from_slice(&e.flags.to_be_bytes());
        o.extend_from_slice(&e.rights.to_be_bytes());
    }
    o
}

// ---------------------------------------------------------------- text

/// The rights of an entry in the words `chmod +a` and `ls -le` use. A folder
/// calls read, write, execute and append list, add_file, search and
/// add_subdirectory. Bits without a name are shown in hexadecimal.
pub fn rights_text(rights: u32, dir: bool) -> String {
    let table: [(u32, &str, &str); 13] = [
        (READ_DATA, "read", "list"),
        (WRITE_DATA, "write", "add_file"),
        (EXECUTE, "execute", "search"),
        (DELETE, "delete", "delete"),
        (APPEND_DATA, "append", "add_subdirectory"),
        (DELETE_CHILD, "delete_child", "delete_child"),
        (READ_ATTR, "readattr", "readattr"),
        (WRITE_ATTR, "writeattr", "writeattr"),
        (READ_EXT, "readextattr", "readextattr"),
        (WRITE_EXT, "writeextattr", "writeextattr"),
        (READ_SEC, "readsecurity", "readsecurity"),
        (WRITE_SEC, "writesecurity", "writesecurity"),
        (TAKE_OWNERSHIP, "chown", "chown"),
    ];
    let mut out: Vec<String> = Vec::new();
    let mut rest = rights;
    for (bit, file, folder) in table {
        if rights & bit != 0 {
            out.push((if dir { folder } else { file }).to_string());
            rest &= !bit;
        }
    }
    if rest != 0 {
        out.push(format!("{rest:#x}"));
    }
    out.join(",")
}

/// One entry as text, like `group:staff deny read,write` (`allow`, `deny`,
/// `audit` or `alarm`), then the flags that apply: `inherited`, the four
/// inheritance ones, and `success` and `failure` of audit and alarm entries.
/// `name_of` gives the name of a user or group when it is known; otherwise
/// the number is shown, and a GUID that is neither is shown as it is.
pub fn describe_ace(e: &Ace, dir: bool, name_of: &dyn Fn(Who) -> Option<String>) -> String {
    let who = match e.who() {
        Some(w @ Who::User(n)) => format!("user:{}", name_of(w).unwrap_or_else(|| n.to_string())),
        Some(w @ Who::Group(n)) => format!("group:{}", name_of(w).unwrap_or_else(|| n.to_string())),
        None => {
            let g: Vec<String> = e.guid.iter().map(|b| format!("{b:02X}")).collect();
            format!(
                "guid:{}-{}-{}-{}-{}",
                g[..4].concat(),
                g[4..6].concat(),
                g[6..8].concat(),
                g[8..10].concat(),
                g[10..].concat()
            )
        }
    };
    let kind = match e.kind() {
        PERMIT => "allow".to_string(),
        DENY => "deny".to_string(),
        AUDIT => "audit".to_string(),
        ALARM => "alarm".to_string(),
        k => format!("kind{k}"),
    };
    let mut text = format!("{who} {kind}");
    let rights = rights_text(e.rights, dir);
    if !rights.is_empty() {
        text.push(' ');
        text.push_str(&rights);
    }
    for (bit, word) in [
        (AUDIT_SUCCESS, "success"),
        (AUDIT_FAILURE, "failure"),
        (INHERITED, "inherited"),
        (FILE_INHERIT, "file_inherit"),
        (DIR_INHERIT, "directory_inherit"),
        (LIMIT_INHERIT, "limit_inherit"),
        (ONLY_INHERIT, "only_inherit"),
    ] {
        if e.flags & bit != 0 {
            text.push(',');
            text.push_str(word);
        }
    }
    text
}

/// Every entry of the ACL, in order, as `describe_ace` shows them: the
/// allow ones the POSIX view holds and also the denies of groups, the audit
/// and alarm entries and the rest it cannot say.
pub fn describe(a: &Acl, dir: bool, name_of: &dyn Fn(Who) -> Option<String>) -> Vec<String> {
    a.aces.iter().map(|e| describe_ace(e, dir, name_of)).collect()
}

// ---------------------------------------------------------------- POSIX

/// The rights a POSIX permission (4 read, 2 write, 1 execute) stands for,
/// as `chmod +a "... allow read,write,execute"` stores them on macOS (read
/// is only READ_DATA, write is WRITE_DATA and APPEND_DATA; on a folder these
/// are list, add_file and add_subdirectory, execute is search). Writing to
/// a folder also lets entries be deleted from it.
fn rights_of(perm: u16, dir: bool) -> u32 {
    let mut r = 0;
    if perm & 4 != 0 {
        r |= READ_DATA;
    }
    if perm & 2 != 0 {
        r |= WRITE_DATA | APPEND_DATA;
        if dir {
            r |= DELETE_CHILD;
        }
    }
    if perm & 1 != 0 {
        r |= EXECUTE;
    }
    r
}

/// The POSIX permission a set of rights gives: read data, write or append
/// data, execute.
fn perm_of(rights: u32) -> u16 {
    u16::from(rights & READ_DATA != 0) * 4
        | u16::from(rights & (WRITE_DATA | APPEND_DATA) != 0) * 2
        | u16::from(rights & EXECUTE != 0)
}

struct Posix {
    owner: u16,
    named_users: Vec<(u32, u16)>,
    group_obj: u16,
    named_groups: Vec<(u32, u16)>,
    mask: Option<u16>,
    other: u16,
}

fn parse_posix(v: &[u8]) -> Result<Posix> {
    let refuse = || FsError::WriteRefused("malformed POSIX ACL value".into());
    if v.len() < 4 || (v.len() - 4) % 8 != 0 || u32::from_le_bytes([v[0], v[1], v[2], v[3]]) != 2 {
        return Err(refuse());
    }
    let mut p = Posix {
        owner: 0,
        named_users: Vec::new(),
        group_obj: 0,
        named_groups: Vec::new(),
        mask: None,
        other: 0,
    };
    for e in v[4..].chunks_exact(8) {
        let tag = u16::from_le_bytes([e[0], e[1]]);
        let perm = u16::from_le_bytes([e[2], e[3]]);
        let id = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        if perm & !7 != 0 {
            return Err(refuse());
        }
        match tag {
            TAG_USER_OBJ => p.owner = perm,
            TAG_USER => p.named_users.push((id, perm)),
            TAG_GROUP_OBJ => p.group_obj = perm,
            TAG_GROUP => p.named_groups.push((id, perm)),
            TAG_MASK => p.mask = Some(perm),
            TAG_OTHER => p.other = perm,
            _ => return Err(refuse()),
        }
    }
    Ok(p)
}

fn posix_value(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut o = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        o.extend_from_slice(&tag.to_le_bytes());
        o.extend_from_slice(&perm.to_le_bytes());
        o.extend_from_slice(&id.to_le_bytes());
    }
    o
}

/// The entries that stand for the named users and groups of a POSIX ACL.
/// `mask` limits what the named entries and the owning group get, as in
/// Linux; a named user's entry also denies what it does not give, because in
/// POSIX a named user is judged by that entry alone.
fn named_aces(p: &Posix, dir: bool, extra_flags: u32) -> Vec<Ace> {
    let mask = p.mask.unwrap_or(7);
    let mut deny = Vec::new();
    let mut allow = Vec::new();
    for &(uid, perm) in &p.named_users {
        let e = perm & mask;
        let missing = 7 & !e;
        if missing != 0 {
            deny.push(Ace {
                guid: user_guid(uid),
                flags: DENY | extra_flags,
                rights: rights_of(missing, dir),
            });
        }
        if e != 0 {
            allow.push(Ace {
                guid: user_guid(uid),
                flags: PERMIT | extra_flags,
                rights: rights_of(e, dir),
            });
        }
    }
    for &(gid, perm) in &p.named_groups {
        let e = perm & mask;
        if e != 0 {
            allow.push(Ace {
                guid: group_guid(gid),
                flags: PERMIT | extra_flags,
                rights: rights_of(e, dir),
            });
        }
    }
    deny.extend(allow);
    deny
}

/// What setting an access ACL does: the permission bits the file gets (the
/// owner and other bits of the ACL; the group bits are those of the owning
/// group under the mask, which is how macOS applies them) and the entries
/// for the named users and groups, access ones without inheritance.
pub fn access_to_aces(v: &[u8], dir: bool) -> Result<(u32, Vec<Ace>)> {
    let p = parse_posix(v)?;
    let group = p.group_obj & p.mask.unwrap_or(7);
    let mode = u32::from(p.owner) << 6 | u32::from(group) << 3 | u32::from(p.other);
    Ok((mode, named_aces(&p, dir, 0)))
}

/// The entries a default ACL of a folder stands for: the same, inheritable
/// by files and folders created in it.
pub fn default_to_aces(v: &[u8]) -> Result<Vec<Ace>> {
    let p = parse_posix(v)?;
    Ok(named_aces(&p, true, FILE_INHERIT | DIR_INHERIT))
}

/// The POSIX view of a macOS ACL.
pub struct Posixed {
    /// Access ACL in the Linux xattr format; None when there are no entries
    /// for named users or groups.
    pub access: Option<Vec<u8>>,
    /// Default ACL (inheritable entries) of a folder.
    pub default: Option<Vec<u8>>,
    /// True when macOS says more than POSIX can: deny entries that are not
    /// the complement of a named user, audit entries, entries for GUIDs that
    /// are not user or group numbers, rights beyond read, write and execute,
    /// inheritance of one kind only.
    pub lossy: bool,
}

/// Whether an entry is one a POSIX ACL can say: an allow of a user or group,
/// or the deny of a user, only about data rights, with no inheritance or
/// inheritance by files and folders together. Everything else (denies of
/// groups, audit entries, entries for other GUIDs, attribute, security or
/// delete rights, inheritance of one kind only) belongs to macOS alone: it
/// is not shown as POSIX and setting a POSIX ACL leaves it where it is.
pub fn managed(e: &Ace) -> bool {
    let inh = e.flags & INHERIT_ANY;
    if inh != 0 && inh != FILE_INHERIT | DIR_INHERIT {
        return false;
    }
    if e.rights & !(READ_DATA | WRITE_DATA | EXECUTE | APPEND_DATA | DELETE_CHILD) != 0 {
        return false;
    }
    matches!((e.kind(), e.who()), (PERMIT, Some(_)) | (DENY, Some(Who::User(_))))
}

/// Translates a macOS ACL of a file with permission bits `mode`.
pub fn to_posix(a: &Acl, mode: u32, dir: bool) -> Posixed {
    let mut lossy = false;
    let mut users: Vec<(u32, u16, u16)> = Vec::new(); // id, allowed, denied
    let mut groups: Vec<(u32, u16)> = Vec::new();
    let mut dusers: Vec<(u32, u16, u16)> = Vec::new();
    let mut dgroups: Vec<(u32, u16)> = Vec::new();
    for e in &a.aces {
        if !managed(e) {
            lossy = true;
            continue;
        }
        let inherit = e.flags & INHERIT_ANY;
        let kind = e.kind();
        let Some(who) = e.who() else { continue };
        let (users, groups) = if inherit == 0 {
            (&mut users, &mut groups)
        } else {
            (&mut dusers, &mut dgroups)
        };
        let perm = perm_of(e.rights);
        match (kind, who) {
            (PERMIT, Who::User(u)) => match users.iter_mut().find(|x| x.0 == u) {
                Some(x) => x.1 |= perm,
                None => users.push((u, perm, 0)),
            },
            (PERMIT, Who::Group(g)) => match groups.iter_mut().find(|x| x.0 == g) {
                Some(x) => x.1 |= perm,
                None => groups.push((g, perm)),
            },
            (DENY, Who::User(u)) => match users.iter_mut().find(|x| x.0 == u) {
                Some(x) => x.2 |= perm,
                None => users.push((u, 0, perm)),
            },
            _ => lossy = true,
        }
    }
    // a deny of a user is only the complement of a named entry
    for (_, allow, deny) in users.iter().chain(dusers.iter()) {
        if allow & deny != 0 || (*deny != 0 && allow | deny != 7) {
            lossy = true;
        }
    }
    let m = |sh: u32| ((mode >> sh) & 7) as u16;
    let build = |owner: u16, group: u16, other: u16, us: &[(u32, u16, u16)], gs: &[(u32, u16)]| -> Option<Vec<u8>> {
        if us.is_empty() && gs.is_empty() {
            return None;
        }
        let mut e = vec![(TAG_USER_OBJ, owner, NO_ID)];
        for &(u, allow, _) in us {
            e.push((TAG_USER, allow, u));
        }
        e.push((TAG_GROUP_OBJ, group, NO_ID));
        for &(g, p) in gs {
            e.push((TAG_GROUP, p, g));
        }
        let mask = us.iter().map(|x| x.1).chain(gs.iter().map(|x| x.1)).fold(group, |a, b| a | b);
        e.push((TAG_MASK, mask, NO_ID));
        e.push((TAG_OTHER, other, NO_ID));
        Some(posix_value(&e))
    };
    let access = build(m(6), m(3), m(0), &users, &groups);
    let default = if dir {
        build(m(6), m(3), m(0), &dusers, &dgroups)
    } else {
        None
    };
    Posixed { access, default, lossy }
}

/// What an ACL looks like once the entries of one class are replaced: the
/// ACL with its access entries (no inheritance) or its inheritable ones
/// swapped for `new`.
pub fn replace_class(a: &mut Acl, default: bool, new: Vec<Ace>) {
    let is_default = |e: &Ace| e.flags & INHERIT_ANY != 0;
    a.aces.retain(|e| !managed(e) || is_default(e) != default);
    if default {
        a.aces.extend(new);
    } else {
        let mut n = new;
        n.append(&mut a.aces);
        a.aces = n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xattr(e: &[(u16, u16, u32)]) -> Vec<u8> {
        posix_value(e)
    }

    #[test]
    fn guids_follow_the_numbers_macos_gives() {
        // as `dscl` printed them on macOS 26.7
        assert_eq!(user_guid(1), [0xff, 0xff, 0xee, 0xee, 0xdd, 0xdd, 0xcc, 0xcc, 0xbb, 0xbb, 0xaa, 0xaa, 0, 0, 0, 1]);
        assert_eq!(group_guid(20)[12..], [0, 0, 0, 0x14]);
        assert_eq!(who_of(&user_guid(0xffff_fffe)), Some(Who::User(0xffff_fffe)));
        assert_eq!(who_of(&group_guid(12)), Some(Who::Group(12)));
        assert_eq!(who_of(&[7; 16]), None);
    }

    #[test]
    fn a_blob_macos_wrote_decodes_and_encodes_back() {
        // `chmod +a "user:daemon allow read,write,execute,append"`, as the Mac stored it
        let mut b = vec![0x01, 0x2c, 0xc1, 0x6d];
        b.extend_from_slice(&[0; 32]);
        b.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]);
        b.extend_from_slice(&user_guid(1));
        b.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0x2e]);
        let a = decode(&b).unwrap();
        assert_eq!(a.aces.len(), 1);
        assert_eq!(a.aces[0].who(), Some(Who::User(1)));
        assert_eq!(a.aces[0].rights, READ_DATA | WRITE_DATA | EXECUTE | APPEND_DATA);
        assert_eq!(encode(&a), b);
        assert!(decode(&b[..40]).is_err());
    }

    #[test]
    fn posix_to_macos_and_back() {
        // user::rw- user:1000:r-x group::r-- group:50:rw- mask::rw- other::---
        let x = xattr(&[(1, 6, NO_ID), (2, 5, 1000), (4, 4, NO_ID), (8, 6, 50), (0x10, 6, NO_ID), (0x20, 0, NO_ID)]);
        let (mode, aces) = access_to_aces(&x, false).unwrap();
        assert_eq!(mode, 0o640);
        // user 1000 gets r-x & rw- = r--, so it is denied write and execute first
        assert_eq!(aces[0].kind(), DENY);
        assert_eq!(aces[0].rights, WRITE_DATA | APPEND_DATA | EXECUTE);
        assert_eq!(aces[1].kind(), PERMIT);
        assert_eq!(aces[1].who(), Some(Who::User(1000)));
        assert_eq!(perm_of(aces[1].rights), 4);
        assert_eq!(aces[2].who(), Some(Who::Group(50)));
        assert_eq!(perm_of(aces[2].rights), 6);
        let acl = Acl { aces, ..Acl::default() };
        let back = to_posix(&acl, mode, false);
        assert!(!back.lossy);
        let p = parse_posix(&back.access.unwrap()).unwrap();
        assert_eq!(p.named_users, vec![(1000, 4)]);
        assert_eq!(p.named_groups, vec![(50, 6)]);
        assert_eq!((p.owner, p.group_obj, p.other, p.mask), (6, 4, 0, Some(6)));
    }

    #[test]
    fn default_entries_are_inheritable() {
        let x = xattr(&[(1, 7, NO_ID), (2, 6, 7), (4, 5, NO_ID), (0x10, 7, NO_ID), (0x20, 5, NO_ID)]);
        let aces = default_to_aces(&x).unwrap();
        assert!(aces.iter().all(|e| e.flags & (FILE_INHERIT | DIR_INHERIT) == FILE_INHERIT | DIR_INHERIT));
        let a = Acl { aces, ..Acl::default() };
        let back = to_posix(&a, 0o755, true);
        assert!(!back.lossy);
        assert!(back.access.is_none());
        let d = parse_posix(&back.default.unwrap()).unwrap();
        assert_eq!(d.named_users, vec![(7, 6)]);
    }

    #[test]
    fn what_posix_cannot_say_is_reported() {
        let deny_group = Ace { guid: group_guid(20), flags: DENY, rights: WRITE_DATA };
        let unknown = Ace { guid: [9; 16], flags: PERMIT, rights: READ_DATA };
        let only_files = Ace { guid: user_guid(3), flags: PERMIT | FILE_INHERIT, rights: READ_DATA };
        let extra = Ace { guid: user_guid(3), flags: PERMIT, rights: READ_DATA | READ_SEC };
        for e in [deny_group, unknown, only_files, extra] {
            let a = Acl { aces: vec![e], ..Acl::default() };
            assert!(to_posix(&a, 0o644, false).lossy);
        }
    }

    #[test]
    fn replacing_leaves_what_posix_cannot_say() {
        let deny_group = Ace { guid: group_guid(20), flags: DENY, rights: WRITE_DATA };
        let attr = Ace { guid: user_guid(3), flags: PERMIT, rights: READ_ATTR };
        let old = Ace { guid: user_guid(5), flags: PERMIT, rights: READ_DATA };
        let mut a = Acl { aces: vec![deny_group.clone(), old, attr.clone()], ..Acl::default() };
        replace_class(&mut a, false, vec![Ace { guid: user_guid(8), flags: PERMIT, rights: READ_DATA }]);
        assert_eq!(a.aces.len(), 3);
        assert_eq!(a.aces[0].who(), Some(Who::User(8)));
        assert!(a.aces.contains(&deny_group) && a.aces.contains(&attr));
        replace_class(&mut a, false, vec![]);
        assert_eq!(a.aces, vec![deny_group, attr]);
    }

    #[test]
    fn deny_and_audit_entries_are_shown_as_text() {
        let none = |_: Who| None;
        let deny = Ace { guid: group_guid(20), flags: DENY, rights: READ_DATA };
        assert_eq!(describe_ace(&deny, false, &none), "group:20 deny read");
        assert_eq!(describe_ace(&deny, true, &none), "group:20 deny list");
        let named = |w: Who| (w == Who::Group(20)).then(|| "staff".to_string());
        assert_eq!(describe_ace(&deny, false, &named), "group:staff deny read");
        let audit = Ace { guid: user_guid(501), flags: AUDIT | AUDIT_SUCCESS | AUDIT_FAILURE, rights: WRITE_DATA | DELETE };
        assert_eq!(describe_ace(&audit, false, &none), "user:501 audit write,delete,success,failure");
        let inh = Ace { guid: group_guid(1), flags: PERMIT | FILE_INHERIT | DIR_INHERIT | INHERITED, rights: READ_SEC | 0x4000_0000 };
        assert_eq!(
            describe_ace(&inh, true, &none),
            "group:1 allow readsecurity,0x40000000,inherited,file_inherit,directory_inherit"
        );
        let other = Ace { guid: [0xAB; 16], flags: ALARM, rights: 0 };
        assert_eq!(describe_ace(&other, false, &none), "guid:ABABABAB-ABAB-ABAB-ABAB-ABABABABABAB alarm");
        let a = Acl { aces: vec![deny.clone(), audit.clone()], ..Acl::default() };
        assert_eq!(describe(&a, false, &none).len(), 2);
    }

    #[test]
    fn audit_and_alarm_entries_survive_a_posix_edit() {
        let audit = Ace { guid: user_guid(5), flags: AUDIT | AUDIT_FAILURE, rights: READ_DATA };
        let alarm = Ace { guid: group_guid(9), flags: ALARM, rights: WRITE_DATA };
        let deny_group = Ace { guid: group_guid(20), flags: DENY, rights: READ_DATA };
        assert!(!managed(&audit) && !managed(&alarm) && !managed(&deny_group));
        let mut a = Acl { aces: vec![audit.clone(), deny_group.clone(), alarm.clone()], ..Acl::default() };
        assert!(to_posix(&a, 0o644, false).lossy);
        replace_class(&mut a, false, vec![Ace { guid: user_guid(8), flags: PERMIT, rights: READ_DATA }]);
        replace_class(&mut a, true, vec![]);
        replace_class(&mut a, false, vec![]);
        assert_eq!(a.aces, vec![audit, deny_group, alarm]);
        // and the bytes written back are the ones read
        assert_eq!(decode(&encode(&a)).unwrap(), a);
    }

    #[test]
    fn replacing_one_class_keeps_the_other() {
        let acc = Ace { guid: user_guid(5), flags: PERMIT, rights: READ_DATA };
        let inh = Ace { guid: user_guid(6), flags: PERMIT | FILE_INHERIT | DIR_INHERIT, rights: READ_DATA };
        let mut a = Acl { aces: vec![acc.clone(), inh.clone()], ..Acl::default() };
        replace_class(&mut a, false, vec![Ace { guid: user_guid(8), ..acc }]);
        assert_eq!(a.aces.len(), 2);
        assert_eq!(a.aces[0].who(), Some(Who::User(8)));
        assert_eq!(a.aces[1], inh);
        replace_class(&mut a, true, vec![]);
        assert_eq!(a.aces.len(), 1);
    }
}
