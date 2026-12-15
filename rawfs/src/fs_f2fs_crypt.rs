//! fscrypt for F2FS: names and contents of encrypted folders, read only.
//! The shared core is `crate::fs_crypt`; this file connects it to F2FS.
//!
//! The writer keeps refusing every change in or to an encrypted folder
//! (`fs_f2fs_ops`), and resolves paths with the raw `Vol::resolve`, which
//! never looks inside an encrypted folder: only the reading side of the
//! engine sees decrypted names and placeholders.

use super::node::Inode;
use super::{F2fsFs, NEW_ADDR, NULL_ADDR, Vol};
use crate::fs_core::{FsError, LockedPart, Result};
use crate::fs_crypt::{self, Context, FileCipher, Kind, Root};

/// Most folders the scan for encrypted folders visits.
const SCAN_LIMIT: usize = 200_000;

impl Vol {
    pub(crate) fn fscrypt_context(&self, inode: &Inode) -> Result<Context> {
        for (index, name, value) in self.xattrs(inode)? {
            if index == fs_crypt::XATTR_INDEX && name == fs_crypt::XATTR_NAME {
                return Context::parse(&value);
            }
        }
        Err(FsError::Unsupported(
            "an encrypted inode has no encryption context".into(),
        ))
    }
}

impl F2fsFs {
    fn fscrypt_cipher(&self, inode: &Inode, kind: Kind) -> Result<(Context, FileCipher)> {
        let ctx = self.vol.fscrypt_context(inode)?;
        let fc = self.crypt.cipher(
            &ctx,
            u64::from(inode.ino),
            &self.vol.g.uuid,
            kind,
            self.vol.g.bs,
        )?;
        Ok((ctx, fc))
    }

    /// Checks the hash kept with every entry of a folder that is both
    /// encrypted and casefolded against the keyed hash of its plain name
    /// (the key must be given), and the copy of it that follows the name in
    /// the inode of the entry. `fsck.f2fs` cannot do this: without the key it
    /// can only trust the stored hashes.
    pub fn verify_dentry_hashes(&self, path: &str) -> Result<fs_crypt::DirentHashReport> {
        let (number, _) = self.view_resolve(path)?;
        let dir = self.vol.read_inode(number)?;
        if !dir.is_dir() || !dir.encrypted() || dir.flags & super::node::FL_CASEFOLD == 0 {
            return Err(FsError::Unsupported(
                "not a folder that is both encrypted and casefolded".into(),
            ));
        }
        let (_, fc) = self.fscrypt_cipher(&dir, Kind::Names)?;
        let key = fc.dirhash_key().ok_or_else(|| {
            FsError::Unsupported("a casefolded folder needs an encryption policy of version 2".into())
        })?;
        let mut report = fs_crypt::DirentHashReport::default();
        for (_, d) in self.vol.dir_entries_raw(&dir)? {
            if d.name == b"." || d.name == b".." {
                continue;
            }
            let plain = fc.decrypt_name(&d.name);
            let mut good = plain
                .as_deref()
                .is_some_and(|n| super::dir::encrypted_casefold_hash(key, n) == d.hash);
            // The inode keeps the same hash after its name (when it fits and
            // the inode still carries this name: a rename leaves it alone).
            let child = self.vol.read_inode(d.ino)?;
            let n = u32::from_le_bytes(child.raw[super::node::I_NAME_LEN..super::node::I_NAME].try_into().unwrap()) as usize;
            if n == d.name.len() && n + 4 <= super::dir::NAME_LEN && child.raw[super::node::I_NAME..super::node::I_NAME + n] == d.name[..] {
                good &= u32::from_le_bytes(child.raw[super::node::I_NAME + n..super::node::I_NAME + 4 + n].try_into().unwrap()) == d.hash;
            }
            report.checked += 1;
            if !good {
                report.bad.push(match plain {
                    Some(p) => String::from_utf8_lossy(&p).into_owned(),
                    None => fs_crypt::nokey_name(&d.name),
                });
            }
        }
        Ok(report)
    }

    /// (inode, shown name) of the entries of a folder, as the reading side
    /// of the engine sees them.
    pub(crate) fn view_entries(&self, dir: &Inode) -> Result<Vec<(u32, String)>> {
        let enc = dir.encrypted();
        let fc = if enc {
            let ctx = self.vol.fscrypt_context(dir)?;
            self.crypt
                .cipher(
                    &ctx,
                    u64::from(dir.ino),
                    &self.vol.g.uuid,
                    Kind::Names,
                    self.vol.g.bs,
                )
                .ok()
        } else {
            None
        };
        let mut out = Vec::new();
        for (_, d) in self.vol.dir_entries_raw(dir)? {
            let name = if enc {
                fs_crypt::shown_name(fc.as_ref(), &d.name)
            } else {
                String::from_utf8_lossy(&d.name).into_owned()
            };
            out.push((d.ino, name));
        }
        Ok(out)
    }

    /// Resolves a path for reading: through encrypted folders too.
    pub(crate) fn view_resolve(&self, path: &str) -> Result<(u32, String)> {
        super::node::resolve_with(
            self.vol.g.root_ino,
            path,
            |ino| self.vol.read_inode(ino),
            |dir, name| {
                if dir.encrypted() && self.has_fscrypt() {
                    let entries = self.view_entries(dir)?;
                    // A casefolded folder finds another spelling of a name too.
                    let fold = dir.flags & super::node::FL_CASEFOLD != 0;
                    Ok(entries
                        .iter()
                        .find(|(_, n)| n == name)
                        .or_else(|| {
                            fold.then(|| {
                                entries.iter().find(|(_, n)| {
                                    super::dir::same_folded(n.as_bytes(), name.as_bytes())
                                })
                            })
                            .flatten()
                        })
                        .map(|(i, _)| *i))
                } else {
                    Ok(self.vol.find(dir, name.as_bytes())?.map(|e| e.ino))
                }
            },
        )
    }

    pub(crate) fn has_fscrypt(&self) -> bool {
        self.vol.g.features & super::F_ENCRYPT != 0
    }

    /// Reads the contents of an encrypted regular file.
    pub(crate) fn read_encrypted_range(
        &self,
        inode: &Inode,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        if !self.has_fscrypt() {
            return Err(FsError::Unsupported(
                "the file is encrypted (fscrypt)".into(),
            ));
        }
        if inode.cluster_log.is_some() {
            return Err(FsError::Unsupported(
                "the file is encrypted and compressed (fscrypt with F2FS compression)".into(),
            ));
        }
        let (_, fc) = self.fscrypt_cipher(inode, Kind::Contents)?;
        if offset >= inode.size || buf.is_empty() {
            return Ok(0);
        }
        let want = ((buf.len() as u64).min(inode.size - offset)) as usize;
        let bs = self.vol.g.bs;
        let mut done = 0usize;
        while done < want {
            let abs = offset + done as u64;
            let idx = abs / bs as u64;
            let within = (abs % bs as u64) as usize;
            let take = (want - done).min(bs - within);
            match self.vol.data_block(inode, idx)? {
                Some((a, mut blk)) if a != NULL_ADDR && a != NEW_ADDR => {
                    fc.decrypt_block(idx, &mut blk)
                        .map_err(|e| FsError::Corrupt(format!("decryption failed: {e}")))?;
                    buf[done..done + take].copy_from_slice(&blk[within..within + take]);
                }
                _ => buf[done..done + take].fill(0),
            }
            done += take;
        }
        Ok(want)
    }

    fn scan_fscrypt(&self) {
        if self.crypt.roots().is_some() {
            return;
        }
        let mut roots: Vec<Root> = Vec::new();
        let mut stack: Vec<(u32, String)> = vec![(self.vol.g.root_ino, String::new())];
        let mut seen = std::collections::HashSet::new();
        let mut visited = 0usize;
        while let Some((n, path)) = stack.pop() {
            visited += 1;
            if visited > SCAN_LIMIT || !seen.insert(n) {
                continue;
            }
            let Ok(dir) = self.vol.read_inode(n) else {
                continue;
            };
            if !dir.is_dir() {
                continue;
            }
            if dir.encrypted() {
                let Ok(ctx) = self.vol.fscrypt_context(&dir) else {
                    continue;
                };
                let part = ctx.part_id();
                let p = if path.is_empty() {
                    "/".to_string()
                } else {
                    path.clone()
                };
                if let Some(r) = roots.iter_mut().find(|r| r.part == part) {
                    r.count += 1;
                } else {
                    let samples = self
                        .vol
                        .dir_entries_raw(&dir)
                        .map(|v| {
                            v.into_iter()
                                .filter(|(_, d)| {
                                    d.name != b"." && d.name != b".." && d.name.len() >= 16
                                })
                                .take(8)
                                .map(|(_, d)| d.name)
                                .collect()
                        })
                        .unwrap_or_default();
                    roots.push(Root {
                        part,
                        path: p,
                        count: 1,
                        ctx,
                        ino: u64::from(n),
                        samples,
                    });
                }
                continue;
            }
            let Ok(list) = self.vol.dir_entries_raw(&dir) else {
                continue;
            };
            for (_, d) in list {
                if d.name == b"." || d.name == b".." {
                    continue;
                }
                if let Ok(ci) = self.vol.read_inode(d.ino)
                    && ci.is_dir()
                {
                    stack.push((
                        d.ino,
                        format!("{path}/{}", String::from_utf8_lossy(&d.name)),
                    ));
                }
            }
        }
        roots.sort_by(|a, b| a.path.cmp(&b.path));
        self.crypt.set_roots(roots);
    }

    pub(crate) fn fscrypt_locked(&self) -> Vec<LockedPart> {
        if !self.has_fscrypt() {
            return Vec::new();
        }
        self.scan_fscrypt();
        self.crypt.locked()
    }

    pub(crate) fn fscrypt_unlock(&mut self, part: &str, secret: &str) -> Result<()> {
        if !self.has_fscrypt() {
            return Err(FsError::Unsupported(
                "this volume has no encrypted folders".into(),
            ));
        }
        self.scan_fscrypt();
        // F2FS volumes carry no passphrase salt: raw keys only.
        self.crypt.unlock(part, secret, None)
    }
}
