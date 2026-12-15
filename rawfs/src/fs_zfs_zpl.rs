//! fs_zfs_zpl — the ZFS POSIX layer: the master node, system attributes
//! (SA) and legacy znodes, directories, symlinks and extended attributes
//! (SA-packed and directory-based).

use std::collections::HashMap;

use super::dmu::{self, Dnode, Objset, Zap, ot};
use super::nvlist::{self, NvValue};
use super::pool::{Pool, corrupt, r16, r32, r64, unsupported};
use crate::fs_core::Result;

/// ZPL attribute names (as registered in the SA registry).
pub const A_MODE: &str = "ZPL_MODE";
pub const A_SIZE: &str = "ZPL_SIZE";
pub const A_GEN: &str = "ZPL_GEN";
pub const A_UID: &str = "ZPL_UID";
pub const A_GID: &str = "ZPL_GID";
pub const A_PARENT: &str = "ZPL_PARENT";
pub const A_FLAGS: &str = "ZPL_FLAGS";
pub const A_ATIME: &str = "ZPL_ATIME";
pub const A_MTIME: &str = "ZPL_MTIME";
pub const A_CTIME: &str = "ZPL_CTIME";
pub const A_CRTIME: &str = "ZPL_CRTIME";
pub const A_LINKS: &str = "ZPL_LINKS";
pub const A_XATTR: &str = "ZPL_XATTR";
pub const A_SYMLINK: &str = "ZPL_SYMLINK";
pub const A_DXATTR: &str = "ZPL_DXATTR";
pub const A_PROJID: &str = "ZPL_PROJID";
pub const A_DACL_COUNT: &str = "ZPL_DACL_COUNT";
pub const A_DACL_ACES: &str = "ZPL_DACL_ACES";

pub const SA_MAGIC: u32 = 0x2F505A;

pub const ZFS_IMMUTABLE: u64 = 0x0000_0010_0000_0000;
pub const ZFS_APPENDONLY: u64 = 0x0000_0040_0000_0000;
pub const ZFS_PROJID: u64 = 0x0000_8000_0000_0000;

pub const S_IFMT: u64 = 0o170000;
pub const S_IFDIR: u64 = 0o040000;
pub const S_IFREG: u64 = 0o100000;
pub const S_IFLNK: u64 = 0o120000;

/// Size of the legacy znode_phys_t in the bonus buffer.
pub const ZNODE_PHYS_SIZE: usize = 264;

/// The registered attributes and layouts of one object set.
#[derive(Clone, Debug, Default)]
pub struct SaTable {
    /// attr number -> (name, fixed length or 0 for variable)
    pub attrs: HashMap<u16, (String, u16)>,
    pub by_name: HashMap<String, u16>,
    pub layouts: HashMap<u64, Vec<u16>>,
    pub registry_obj: u64,
    pub layouts_obj: u64,
}

impl SaTable {
    pub fn load(pool: &Pool, os: &Objset, master: u64) -> Result<SaTable> {
        let mz = Zap::open_obj(pool, os, master)?;
        let mut t = SaTable::default();
        if let Some(reg) = mz.lookup_u64("REGISTRY")? {
            t.registry_obj = reg;
            for e in Zap::open_obj(pool, os, reg)?.entries()? {
                let v = e.first();
                let num = (v & 0xffff) as u16;
                let len = ((v >> 24) & 0xffff) as u16;
                let name = e.name_str();
                t.by_name.insert(name.clone(), num);
                t.attrs.insert(num, (name, len));
            }
        }
        if let Some(lay) = mz.lookup_u64("LAYOUTS")? {
            t.layouts_obj = lay;
            for e in Zap::open_obj(pool, os, lay)?.entries()? {
                let Ok(num) = e.name_str().parse::<u64>() else {
                    continue;
                };
                t.layouts
                    .insert(num, e.values.iter().map(|&v| v as u16).collect());
            }
        }
        Ok(t)
    }
}

/// The attributes of one file, decoded from either representation.
#[derive(Clone, Debug, Default)]
pub struct Znode {
    pub obj: u64,
    pub mode: u64,
    pub size: u64,
    pub uid: u64,
    pub gid: u64,
    pub links: u64,
    pub parent: u64,
    pub flags: u64,
    pub xattr: u64,
    pub projid: Option<u64>,
    pub atime: [u64; 2],
    pub mtime: [u64; 2],
    pub ctime: [u64; 2],
    pub crtime: [u64; 2],
    /// Symlink target stored in the attributes (SA, or legacy bonus).
    pub symlink: Option<Vec<u8>>,
    /// Packed nvlist of SA extended attributes.
    pub dxattr: Option<Vec<u8>>,
    /// Every SA attribute as raw bytes, by name (the writer rebuilds from it).
    pub sa: Vec<(String, Vec<u8>)>,
    pub dnode: Option<Dnode>,
}

impl Znode {
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    pub fn is_symlink(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }
    pub fn is_reg(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }
}

fn pair(b: &[u8], be: bool) -> [u64; 2] {
    [r64(b, 0, be), r64(b, 8, be)]
}

/// Decodes the SA attributes in one buffer (bonus or spill), appending to
/// `out` as (name, bytes).
fn sa_decode(t: &SaTable, buf: &[u8], be: bool, out: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
    if buf.len() < 8 {
        return Err(corrupt("SA header too short"));
    }
    let magic = r32(buf, 0, be);
    if magic != SA_MAGIC {
        return Err(corrupt(format!("bad SA magic {magic:#x}")));
    }
    let info = r16(buf, 4, be);
    let layout = (info & 0x3ff) as u64;
    let hdrsize = ((info >> 10) as usize) * 8;
    let attrs = t
        .layouts
        .get(&layout)
        .ok_or_else(|| corrupt(format!("SA layout {layout} is not registered")))?;
    let mut at = hdrsize;
    let mut var = 0usize;
    for &a in attrs {
        let (name, fixed) = t
            .attrs
            .get(&a)
            .ok_or_else(|| corrupt(format!("SA attribute {a} is not registered")))?;
        let len = if *fixed != 0 {
            *fixed as usize
        } else {
            let p = 6 + var * 2;
            if p + 2 > hdrsize {
                return Err(corrupt("SA header without room for a length"));
            }
            var += 1;
            r16(buf, p, be) as usize
        };
        let data = buf
            .get(at..at + len)
            .ok_or_else(|| corrupt("SA attribute past the end of its buffer"))?;
        out.push((name.clone(), data.to_vec()));
        at = (at + len + 7) & !7;
    }
    Ok(())
}

/// Reads the znode of object `obj`.
pub fn read_znode(pool: &Pool, os: &Objset, sa: Option<&SaTable>, obj: u64) -> Result<Znode> {
    let dn = os.dnode(pool, obj)?;
    znode_from_dnode(pool, sa, obj, dn)
}

pub fn znode_from_dnode(pool: &Pool, sa: Option<&SaTable>, obj: u64, dn: Dnode) -> Result<Znode> {
    if dn.is_free() {
        return Err(corrupt(format!("object {obj} is free")));
    }
    let be = dn.be;
    let bonus = dn.bonus();
    let mut z = Znode {
        obj,
        ..Znode::default()
    };
    match dn.bonustype {
        ot::ZNODE => {
            if bonus.len() < ZNODE_PHYS_SIZE {
                return Err(corrupt("legacy znode too short"));
            }
            z.atime = pair(&bonus[0..], be);
            z.mtime = pair(&bonus[16..], be);
            z.ctime = pair(&bonus[32..], be);
            z.crtime = pair(&bonus[48..], be);
            z.mode = r64(bonus, 72, be);
            z.size = r64(bonus, 80, be);
            z.parent = r64(bonus, 88, be);
            z.links = r64(bonus, 96, be);
            z.xattr = r64(bonus, 104, be);
            z.flags = r64(bonus, 120, be);
            z.uid = r64(bonus, 128, be);
            z.gid = r64(bonus, 136, be);
            if z.is_symlink() && ZNODE_PHYS_SIZE + z.size as usize <= bonus.len() {
                z.symlink =
                    Some(bonus[ZNODE_PHYS_SIZE..ZNODE_PHYS_SIZE + z.size as usize].to_vec());
            }
        }
        ot::SA => {
            let t = sa.ok_or_else(|| corrupt("SA znode in an object set without SA"))?;
            let mut attrs = Vec::new();
            sa_decode(t, bonus, be, &mut attrs)?;
            if let Some(spill) = &dn.spill {
                if !spill.is_hole() {
                    let b = pool.read_block_k(spill, dn.key.as_deref())?;
                    sa_decode(t, &b, !spill.little, &mut attrs)?;
                }
            }
            for (name, v) in &attrs {
                let u = |i: usize| {
                    if v.len() >= i * 8 + 8 {
                        r64(v, i * 8, be)
                    } else {
                        0
                    }
                };
                match name.as_str() {
                    A_MODE => z.mode = u(0),
                    A_SIZE => z.size = u(0),
                    A_UID => z.uid = u(0),
                    A_GID => z.gid = u(0),
                    A_PARENT => z.parent = u(0),
                    A_FLAGS => z.flags = u(0),
                    A_LINKS => z.links = u(0),
                    A_XATTR => z.xattr = u(0),
                    A_PROJID => z.projid = Some(u(0)),
                    A_ATIME => z.atime = [u(0), u(1)],
                    A_MTIME => z.mtime = [u(0), u(1)],
                    A_CTIME => z.ctime = [u(0), u(1)],
                    A_CRTIME => z.crtime = [u(0), u(1)],
                    A_SYMLINK => z.symlink = Some(v.clone()),
                    A_DXATTR => z.dxattr = Some(v.clone()),
                    _ => {}
                }
            }
            z.sa = attrs;
        }
        other => {
            return Err(unsupported(format!(
                "object {obj} has bonus type {other}, not a file"
            )));
        }
    }
    z.dnode = Some(dn);
    Ok(z)
}

/// A directory entry: name, object and the type in the high bits.
#[derive(Clone, Debug)]
pub struct DirEnt {
    pub name: String,
    pub raw_name: Vec<u8>,
    pub obj: u64,
}

/// Every entry of a directory object.
pub fn read_dir(pool: &Pool, dn: &Dnode) -> Result<Vec<DirEnt>> {
    let zap = Zap::open(pool, dn)?;
    Ok(zap
        .entries()?
        .into_iter()
        .map(|e| {
            let v = e.first();
            DirEnt {
                name: e.name_str(),
                raw_name: e.name,
                obj: v & ((1 << 48) - 1),
            }
        })
        .collect())
}

/// Looks one name up in a directory.
pub fn dir_lookup(pool: &Pool, dn: &Dnode, name: &str) -> Result<Option<u64>> {
    let zap = Zap::open(pool, dn)?;
    Ok(zap
        .lookup(name.as_bytes())?
        .map(|e| e.first() & ((1 << 48) - 1)))
}

/// The target of a symbolic link.
pub fn read_symlink(pool: &Pool, z: &Znode) -> Result<Vec<u8>> {
    if let Some(s) = &z.symlink {
        return Ok(s.clone());
    }
    let dn = z
        .dnode
        .as_ref()
        .ok_or_else(|| corrupt("symlink without a dnode"))?;
    if z.size > 4096 {
        return Err(corrupt("symlink target too long"));
    }
    let mut buf = vec![0u8; z.size as usize];
    dmu::read_data(pool, dn, 0, &mut buf)?;
    Ok(buf)
}

/// The name an extended attribute is shown with: names that carry no
/// Linux namespace are user attributes written by another platform.
pub fn xattr_display_name(stored: &str) -> String {
    const NS: [&str; 4] = ["user.", "trusted.", "security.", "system."];
    if NS.iter().any(|p| stored.starts_with(p)) {
        stored.to_string()
    } else {
        format!("user.{stored}")
    }
}

/// Extended attributes: SA-packed ones and those in the hidden xattr
/// directory, as (display name, value, stored name, in_sa).
pub fn read_xattrs(
    pool: &Pool,
    os: &Objset,
    sa: Option<&SaTable>,
    z: &Znode,
) -> Result<Vec<(String, Vec<u8>, String, bool)>> {
    let mut out = Vec::new();
    if let Some(packed) = &z.dxattr {
        let l = nvlist::decode(packed)?;
        for (n, v) in l.pairs {
            if let NvValue::Bytes(b) = v {
                out.push((xattr_display_name(&n), b, n, true));
            }
        }
    }
    if z.xattr != 0 {
        let xdn = os.dnode(pool, z.xattr)?;
        for e in read_dir(pool, &xdn)? {
            let f = read_znode(pool, os, sa, e.obj)?;
            if f.size > 64 << 20 {
                return Err(corrupt("extended attribute too large"));
            }
            let mut v = vec![0u8; f.size as usize];
            if let Some(dn) = &f.dnode {
                dmu::read_data(pool, dn, 0, &mut v)?;
            }
            if out.iter().any(|(_, _, n, _)| *n == e.name) {
                continue;
            }
            out.push((xattr_display_name(&e.name), v, e.name, false));
        }
    }
    Ok(out)
}
