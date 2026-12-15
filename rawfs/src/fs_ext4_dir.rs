//! ext2/3/4 directories: entry parsing, lookup and listing.

use crate::disk::DiskSource;
use crate::fs_core::{Entry, FsError, Result};

use crate::fs_ext4::Ext4Fs;
use crate::fs_ext4::extents;
use crate::fs_ext4::inode::{FLAG_INLINE, Inode, ROOT_INO};

#[derive(Debug, Clone)]
pub struct RawDirEntry {
    pub ino: u32,
    pub name: String,
    pub file_type: u8,
}

/// Parses the valid entries of a directory block.
/// The (hash, minor hash) the kernel stores after the name of each entry of
/// a folder that is both encrypted and casefolded (its names cannot be
/// hashed without the key): SipHash-2-4 of the casefolded plain name (the
/// plain name itself when it cannot be folded) under the folder's dirhash
/// key. The upper 32 bits are the hash, with the low bit cleared as for the
/// other hash kinds, and the lower 32 bits the minor hash.
pub fn encrypted_casefold_hashes(key: [u64; 2], name: &[u8]) -> (u32, u32) {
    let folded = super::casefold::folded(name);
    let s = crate::fs_crypt::siphash24(key, folded.as_deref().unwrap_or(name));
    let mut hash = ((s >> 32) as u32) & !1;
    hash = super::htree::clamp_hash(hash);
    (hash, s as u32)
}

pub fn parse_dir_block(b: &[u8]) -> Vec<RawDirEntry> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p + 8 <= b.len() {
        let ino = crate::fs_ext4::util::le32(b, p);
        let rec = crate::fs_ext4::util::le16(b, p + 4) as usize;
        if rec < 8 || p + rec > b.len() {
            break; // inconsistent structure: stop at this block
        }
        if ino != 0 {
            let name_len = b[p + 6] as usize;
            if name_len > 0 && 8 + name_len <= rec {
                let name = String::from_utf8_lossy(&b[p + 8..p + 8 + name_len]).into_owned();
                out.push(RawDirEntry {
                    ino,
                    name,
                    file_type: b[p + 7],
                });
            }
        }
        p += rec;
    }
    out
}

impl Ext4Fs {
    /// Lists the valid entries of a directory given by its inode.
    pub fn list_dir_ino(&self, dir: &Inode) -> Result<Vec<(u32, String)>> {
        if !dir.is_dir() {
            return Err(FsError::NotADirectory(format!("inode {}", dir.number)));
        }
        if self.is_encrypted(dir) {
            return self.list_encrypted_dir(dir);
        }
        let bs = self.block_size as usize;
        let mut buf = vec![0u8; bs];
        let mut out = Vec::new();
        if dir.flags & FLAG_INLINE != 0 {
            // The parent's number, then entries; more of them in the
            // attribute that continues the inode.
            let all = self.inline_content(dir)?;
            out.push((dir.number, ".".to_string()));
            out.push((crate::fs_ext4::util::le32(&all, 0), "..".to_string()));
            let end = (dir.size as usize).clamp(4, all.len());
            for part in [&all[4..end.min(60)], &all[60.min(end)..end]] {
                for e in parse_dir_block(part) {
                    out.push((e.ino, e.name));
                }
            }
            return Ok(out);
        }
        let mut off: u64 = 0;
        while off < dir.size {
            let n = self.read_inode_range(dir, off, &mut buf)?;
            if n == 0 {
                break;
            }
            for e in parse_dir_block(&buf[..n]) {
                out.push((e.ino, e.name));
            }
            off += n as u64;
        }
        Ok(out)
    }

    /// Searches for an exact name inside the directory; returns the child's inode.
    pub fn find_in_dir(&self, dir: &Inode, name: &str) -> Result<Option<u32>> {
        if name.len() > 255 {
            return Err(FsError::Unsupported("name longer than 255 bytes".into()));
        }
        let fold = dir.flags & super::inode::FLAG_CASEFOLD != 0;
        for (cino, cname) in self.list_dir_ino(dir)? {
            if cname == name || (fold && super::casefold::same(&cname, name)) {
                return Ok(Some(cino));
            }
        }
        Ok(None)
    }

    /// Resolves an absolute path; returns (inode, name of the last component).
    pub fn lookup_inode(&self, path: &str) -> Result<(u32, String)> {
        let comps = crate::fs_core::split_path(path)?;
        let mut cur = ROOT_INO;
        let mut last_name = String::from("/");
        for c in comps {
            let d = self.read_inode(cur)?;
            if !d.is_dir() {
                return Err(FsError::NotADirectory(format!("/{}", c)));
            }
            match self.find_in_dir(&d, &c)? {
                Some(i) => {
                    cur = i;
                    last_name = c;
                }
                None => return Err(FsError::NotFound(c)),
            }
        }
        Ok((cur, last_name))
    }

    /// Resolves the parent of a path (for writing): (parent inode, final name).
    pub fn lookup_parent(&self, path: &str) -> Result<(u32, String)> {
        let comps = crate::fs_core::split_path(path)?;
        if comps.is_empty() {
            return Err(FsError::WriteRefused(
                "root path cannot be a write target".into(),
            ));
        }
        let (parent, _) = self.lookup_inode(&parent_str(path))?;
        Ok((parent, comps.last().unwrap().clone()))
    }

    pub fn entry_from_inode(&self, ino: u32, name: String) -> Result<Entry> {
        let i = self.read_inode(ino)?;
        Ok(Entry {
            name,
            inode: ino,
            is_dir: i.is_dir(),
            is_symlink: i.is_symlink(),
            size: i.size,
            mode: i.mode as u32,
            marks: u8::from(i.flags & crate::fs_ext4::inode::FLAG_IMMUTABLE != 0)
                | (u8::from(i.flags & crate::fs_ext4::inode::FLAG_APPEND != 0) << 1),
        })
    }

    /// Physical blocks + contents of all directory blocks (writing).
    pub(crate) fn dir_blocks(&self, dir: &Inode) -> Result<Vec<(u64, Vec<u8>)>> {
        let bs = self.block_size as usize;
        let nblocks = dir.size.div_ceil(self.block_size);
        let mut out = Vec::with_capacity(nblocks as usize);
        let mut scratch = vec![0u8; bs];
        for b in 0..nblocks {
            match self.resolve_logical(dir, b)? {
                extents::Hit::Data(p) => {
                    self.read_phys_block(p, &mut scratch)?;
                    out.push((p, scratch.clone()));
                }
                _ => {
                    return Err(FsError::Corrupt(format!(
                        "block {} of directory {} is a hole",
                        b, dir.number
                    )));
                }
            }
        }
        Ok(out)
    }

    pub(crate) fn write_phys(&self, phys: u64, data: &[u8]) -> Result<()> {
        let off = self.base + phys * self.block_size;
        self.src
            .write_at(off, data)
            .map_err(FsError::Io)
            .and_then(|n| {
                if n < data.len() {
                    Err(FsError::Corrupt("short write to the device".into()))
                } else {
                    Ok(())
                }
            })
    }
}

fn parent_str(path: &str) -> String {
    let comps = crate::fs_core::split_path(path).unwrap_or_default();
    if comps.len() <= 1 {
        return "/".to_string();
    }
    let mut s = String::new();
    for c in &comps[..comps.len() - 1] {
        s.push('/');
        s.push_str(c);
    }
    s
}
