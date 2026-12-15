//! fscrypt for ext4: the names and contents of encrypted folders, read and
//! written. The shared core (context, key derivation, ciphers, key ring) is
//! `crate::fs_crypt`; this file connects it to the ext4 structures.
//!
//! Locked folders list their children as `<encrypted name ...>` placeholders
//! and refuse to read contents (`Unsupported`); once the key is given, names
//! and contents are plain. With the key given the writer also makes new
//! entries in an encrypted folder (same policy, nonce of their own) and
//! keeps the policy rules of the kernel when a name moves or links; without
//! the key it refuses to touch the names of an encrypted folder. File
//! contents are enciphered block by block with the tweak of the block's own
//! number (`FileCipher::encrypt_block`), whole-file (`write_file`) or over a
//! byte range (`write_range`); link targets and names use the CTS cipher.

use crate::fs_core::{FsError, LockedPart, Result};
use crate::fs_crypt::{self, Context, DirentHashReport, Kind, Root};
use crate::fs_ext4::Ext4Fs;
use crate::fs_ext4::inode::{FLAG_ENCRYPT, FLAG_INLINE, Inode, ROOT_INO};
use crate::fs_ext4::super_::INCOMPAT_ENCRYPT;

/// Most folders the scan for encrypted folders visits.
const SCAN_LIMIT: usize = 200_000;

impl Ext4Fs {
    /// Whether the volume has the `encrypt` feature at all.
    pub(crate) fn has_fscrypt(&self) -> bool {
        self.sb.features.incompat & INCOMPAT_ENCRYPT != 0
    }

    /// Whether the inode is encrypted (flag set on a volume with the feature).
    pub(crate) fn is_encrypted(&self, ino: &Inode) -> bool {
        ino.flags & FLAG_ENCRYPT != 0 && self.has_fscrypt()
    }

    /// Whether the entries of `dir` carry their hash after the name (a folder
    /// that is both encrypted and casefolded).
    pub(crate) fn hash_in_dirent(&self, dir: &Inode) -> bool {
        dir.flags & super::inode::FLAG_CASEFOLD != 0 && self.is_encrypted(dir)
    }

    /// The hash and minor hash stored with the entry `name` of `dir` when
    /// `hash_in_dirent` (the key must be given, and the policy must be v2).
    pub(crate) fn dirent_hash(&self, dir: &Inode, name: &str) -> Result<(u32, u32)> {
        let (_, fc) = self.fscrypt_dir_writer(dir)?;
        let key = fc.dirhash_key().ok_or_else(|| {
            FsError::WriteRefused("a casefolded folder needs an encryption policy of version 2".into())
        })?;
        Ok(super::dir::encrypted_casefold_hashes(key, name.as_bytes()))
    }

    /// Checks the hash kept with every entry of a folder that is both
    /// encrypted and casefolded against the keyed hash of its plain name
    /// (the key must be given). `e2fsck` cannot do this: without the key it
    /// can only trust the stored hashes. Names that fail to decrypt, and
    /// entries with no room for the hash, count as bad too.
    pub fn verify_dirent_hashes(&self, path: &str) -> Result<DirentHashReport> {
        let (number, _) = self.lookup_inode(path)?;
        let dir = self.read_inode(number)?;
        if !dir.is_dir() || !self.hash_in_dirent(&dir) {
            return Err(FsError::Unsupported(
                "not a folder that is both encrypted and casefolded".into(),
            ));
        }
        let (_, fc) = self.fscrypt_dir_cipher(&dir)?;
        let key = fc.dirhash_key().ok_or_else(|| {
            FsError::Unsupported("a casefolded folder needs an encryption policy of version 2".into())
        })?;
        let mut report = DirentHashReport::default();
        for (_, blk) in self.dir_blocks(&dir)? {
            let mut p = 0usize;
            while p + 8 <= blk.len() {
                let rec = usize::from(u16::from_le_bytes([blk[p + 4], blk[p + 5]]));
                if rec < 8 || p + rec > blk.len() {
                    break;
                }
                let ino = u32::from_le_bytes(blk[p..p + 4].try_into().unwrap());
                let nl = usize::from(blk[p + 6]);
                let raw = &blk[p + 8..(p + 8 + nl).min(blk.len())];
                if ino != 0 && raw != b"." && raw != b".." {
                    let at = (8 + nl + 3) & !3;
                    let plain = fc.decrypt_name(raw);
                    let good = at + 8 <= rec
                        && plain.as_deref().is_some_and(|n| {
                            let stored = (
                                u32::from_le_bytes(blk[p + at..p + at + 4].try_into().unwrap()),
                                u32::from_le_bytes(blk[p + at + 4..p + at + 8].try_into().unwrap()),
                            );
                            super::dir::encrypted_casefold_hashes(key, n) == stored
                        });
                    report.checked += 1;
                    if !good {
                        report.bad.push(match plain {
                            Some(n) => String::from_utf8_lossy(&n).into_owned(),
                            None => fs_crypt::nokey_name(raw),
                        });
                    }
                }
                p += rec;
            }
        }
        Ok(report)
    }

    fn fscrypt_context(&self, ino: &Inode) -> Result<Context> {
        let (attrs, _) = self.attributes_of(ino)?;
        let v = attrs
            .get(&(fs_crypt::XATTR_INDEX, 1, fs_crypt::XATTR_NAME.to_vec()))
            .ok_or_else(|| {
                FsError::Unsupported("an encrypted inode has no encryption context".into())
            })?;
        Context::parse(v)
    }

    /// The names cipher of an encrypted folder (the key must be given).
    pub(crate) fn fscrypt_dir_cipher(&self, dir: &Inode) -> Result<(Context, fs_crypt::FileCipher)> {
        let ctx = self.fscrypt_context(dir)?;
        let fc = self.crypt.cipher(
            &ctx,
            u64::from(dir.number),
            &self.sb.uuid,
            Kind::Names,
            self.block_size as usize,
        )?;
        Ok((ctx, fc))
    }

    /// The context a new inode of `mode` gets in `dir`: `None` in a plain
    /// folder and for kinds the kernel never encrypts (devices, pipes,
    /// sockets).
    pub(crate) fn child_context(&self, dir: &Inode, mode: u16) -> Result<Option<Context>> {
        if !self.is_encrypted(dir) {
            return Ok(None);
        }
        if !matches!(mode & 0xF000, 0x8000 | 0x4000 | 0xA000) {
            return Ok(None);
        }
        if dir.flags & FLAG_INLINE != 0 {
            // The kernel never makes one (ext4_set_context converts inline
            // data before a folder is encrypted).
            return Err(FsError::WriteRefused(
                "an encrypted folder with inline data".into(),
            ));
        }
        let ctx = self.fscrypt_context(dir)?;
        if !self.crypt.unlocked(&ctx) {
            return Err(FsError::WriteRefused(
                "the folder is encrypted and locked: unlock it with its key first".into(),
            ));
        }
        Ok(Some(ctx.for_child()))
    }

    /// The cipher of a new inode that carries `ctx`.
    pub(crate) fn new_inode_cipher(
        &self,
        ctx: &Context,
        number: u32,
        kind: Kind,
    ) -> Result<fs_crypt::FileCipher> {
        self.crypt
            .cipher(
                ctx,
                u64::from(number),
                &self.sb.uuid,
                kind,
                self.block_size as usize,
            )
            .map_err(|e| match e {
                FsError::Unsupported(m) => FsError::WriteRefused(m),
                e => e,
            })
    }

    /// What the kernel checks before a name moves or links to `dir`: a
    /// regular file, folder or link must have the policy of the folder it
    /// goes to (plain into plain is fine; plain and encrypted never mix).
    pub(crate) fn check_policy_fits(&self, dir: &Inode, target: &Inode) -> Result<()> {
        if !matches!(target.mode & 0xF000, 0x8000 | 0x4000 | 0xA000) {
            return Ok(());
        }
        let here = self.is_encrypted(dir);
        let there = self.is_encrypted(target);
        let mismatch = || {
            FsError::WriteRefused(
                "the encryption policy of the entry and of the folder differ".into(),
            )
        };
        match (here, there) {
            (false, false) => Ok(()),
            (true, true) => {
                let a = self.fscrypt_context(dir)?;
                let b = self.fscrypt_context(target)?;
                if a.same_policy(&b) { Ok(()) } else { Err(mismatch()) }
            }
            _ => Err(mismatch()),
        }
    }

    /// The names cipher a write into an encrypted folder needs (refused when
    /// the key is not given).
    pub(crate) fn fscrypt_dir_writer(&self, dir: &Inode) -> Result<(Context, fs_crypt::FileCipher)> {
        self.fscrypt_dir_cipher(dir).map_err(|e| match e {
            FsError::Unsupported(m) => FsError::WriteRefused(m),
            e => e,
        })
    }

    /// The cipher a write to an existing encrypted inode needs: refused (not
    /// "unsupported") when its key is not given or its policy is one the
    /// reader cannot decrypt, since the writer must be able to read back
    /// what it writes.
    pub(crate) fn fscrypt_writer(&self, ino: &Inode, kind: Kind) -> Result<(Context, fs_crypt::FileCipher)> {
        self.fscrypt_cipher(ino, kind).map_err(|e| match e {
            FsError::Unsupported(m) => FsError::WriteRefused(m),
            e => e,
        })
    }

    pub(crate) fn fscrypt_cipher(&self, ino: &Inode, kind: Kind) -> Result<(Context, fs_crypt::FileCipher)> {
        if ino.flags & FLAG_INLINE != 0 {
            return Err(FsError::Unsupported(
                "an encrypted inode with inline data".into(),
            ));
        }
        let ctx = self.fscrypt_context(ino)?;
        let fc = self.crypt.cipher(
            &ctx,
            u64::from(ino.number),
            &self.sb.uuid,
            kind,
            self.block_size as usize,
        )?;
        Ok((ctx, fc))
    }

    /// Entries of an encrypted folder: names decrypted when the key is
    /// there, placeholders otherwise.
    pub(crate) fn list_encrypted_dir(&self, dir: &Inode) -> Result<Vec<(u32, String)>> {
        if dir.flags & FLAG_INLINE != 0 {
            return Err(FsError::Unsupported(
                "an encrypted folder with inline data".into(),
            ));
        }
        // A damaged context is an error; a missing key only means placeholders.
        self.fscrypt_context(dir)?;
        let fc = self.fscrypt_cipher(dir, Kind::Names).ok().map(|(_, fc)| fc);
        let mut out = Vec::new();
        for (ino, raw) in self.raw_dir_names(dir)? {
            out.push((ino, fs_crypt::shown_name(fc.as_ref(), &raw)));
        }
        Ok(out)
    }

    /// The raw names of a folder, as stored.
    pub(crate) fn raw_dir_names(&self, dir: &Inode) -> Result<Vec<(u32, Vec<u8>)>> {
        let bs = self.block_size as usize;
        let mut buf = vec![0u8; bs];
        let mut out = Vec::new();
        let mut off = 0u64;
        while off < dir.size {
            let n = self.read_inode_range(dir, off, &mut buf)?;
            if n == 0 {
                break;
            }
            out.extend(fs_crypt::parse_ext4_block_raw(&buf[..n]));
            off += n as u64;
        }
        Ok(out)
    }

    /// Reads the contents of an encrypted regular file.
    pub(crate) fn read_encrypted_range(
        &self,
        ino: &Inode,
        off: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        let (_, fc) = self.fscrypt_cipher(ino, Kind::Contents)?;
        if off >= ino.size || buf.is_empty() {
            return Ok(0);
        }
        let want = ((buf.len() as u64).min(ino.size - off)) as usize;
        self.read_blocks(ino, off, &mut buf[..want], |logical, block| {
            fc.decrypt_block(logical, block)
                .map_err(|e| FsError::Corrupt(format!("decryption failed: {e}")))
        })?;
        Ok(want)
    }

    /// The target of an encrypted symbolic link.
    pub(crate) fn read_encrypted_symlink(&self, ino: &Inode) -> Result<String> {
        let (_, fc) = self.fscrypt_cipher(ino, Kind::Names)?;
        let mut raw = vec![0u8; ino.size.min(4096) as usize];
        let n = if self.is_fast_symlink(ino) && ino.flags & FLAG_INLINE == 0 {
            let n = raw.len().min(60);
            raw[..n].copy_from_slice(&ino.iblock[..n]);
            n
        } else {
            self.read_inode_range_raw(ino, 0, &mut raw)?
        };
        raw.truncate(n);
        if raw.len() < 2 {
            return Err(FsError::Corrupt("an encrypted link is too short".into()));
        }
        let len = usize::from(u16::from_le_bytes([raw[0], raw[1]]));
        let body = raw
            .get(2..2 + len)
            .ok_or_else(|| FsError::Corrupt("an encrypted link is cut short".into()))?;
        let t = fc
            .decrypt_name(body)
            .ok_or_else(|| FsError::Corrupt("an encrypted link cannot be decrypted".into()))?;
        Ok(String::from_utf8_lossy(&t).into_owned())
    }

    /// Reads blocks of an inode without any decryption.
    fn read_inode_range_raw(&self, ino: &Inode, off: u64, buf: &mut [u8]) -> Result<usize> {
        if off >= ino.size || buf.is_empty() {
            return Ok(0);
        }
        let want = ((buf.len() as u64).min(ino.size - off)) as usize;
        self.read_blocks(ino, off, &mut buf[..want], |_, _| Ok(()))?;
        Ok(want)
    }

    /// Finds the top folders of every encryption policy (once).
    fn scan_fscrypt(&self) {
        if self.crypt.roots().is_some() {
            return;
        }
        let mut roots: Vec<Root> = Vec::new();
        let mut stack: Vec<(u32, String)> = vec![(ROOT_INO, String::new())];
        let mut seen = std::collections::HashSet::new();
        let mut visited = 0usize;
        while let Some((ino_n, path)) = stack.pop() {
            visited += 1;
            if visited > SCAN_LIMIT || !seen.insert(ino_n) {
                continue;
            }
            let Ok(dir) = self.read_inode(ino_n) else {
                continue;
            };
            if !dir.is_dir() {
                continue;
            }
            if self.is_encrypted(&dir) {
                let Ok(ctx) = self.fscrypt_context(&dir) else {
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
                        .raw_dir_names(&dir)
                        .map(|v| {
                            v.into_iter()
                                .filter(|(_, n)| n != b"." && n != b".." && n.len() >= 16)
                                .take(8)
                                .map(|(_, n)| n)
                                .collect()
                        })
                        .unwrap_or_default();
                    roots.push(Root {
                        part,
                        path: p,
                        count: 1,
                        ctx,
                        ino: u64::from(ino_n),
                        samples,
                    });
                }
                continue;
            }
            let Ok(list) = self.list_dir_ino(&dir) else {
                continue;
            };
            for (c, name) in list {
                if name == "." || name == ".." {
                    continue;
                }
                if let Ok(ci) = self.read_inode(c)
                    && ci.is_dir()
                {
                    stack.push((c, format!("{path}/{name}")));
                }
            }
        }
        roots.sort_by(|a, b| a.path.cmp(&b.path));
        self.crypt.set_roots(roots);
    }

    /// The encrypted folders whose key is still missing.
    pub(crate) fn fscrypt_locked(&self) -> Vec<LockedPart> {
        if !self.has_fscrypt() {
            return Vec::new();
        }
        self.scan_fscrypt();
        self.crypt.locked()
    }

    /// Gives the key of one encrypted folder.
    pub(crate) fn fscrypt_unlock(&mut self, part: &str, secret: &str) -> Result<()> {
        if !self.has_fscrypt() {
            return Err(FsError::Unsupported(
                "this volume has no encrypted folders".into(),
            ));
        }
        self.scan_fscrypt();
        // e4crypt keeps the salt of passphrase keys in the superblock.
        let salt = self.sb.raw.get(0x258..0x268).map(<[u8]>::to_vec);
        self.crypt.unlock(part, secret, salt.as_deref())
    }
}
