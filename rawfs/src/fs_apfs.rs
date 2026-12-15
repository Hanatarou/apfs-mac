//! fs_apfs — APFS engine (reader and writer), no driver.
//!
//! Reading: the newest checkpoint whose superblock, checkpoint map and
//! ephemeral objects verify (Fletcher-64) is used; the container and volume
//! object maps are followed snapshot-aware; every volume of the container is
//! shown (as a top-level folder named after it when there are several);
//! inodes, hashed and unhashed directory records with case and
//! normalization insensitive lookups, file extents and holes, embedded and
//! stream attributes, hard links, symbolic links, and decmpfs compression
//! (zlib, LZVN, LZFSE, stored) are read. Snapshots appear read-only in a
//! `.snapshots` folder at the root of their volume. Encrypted volumes are
//! read once unlocked with their passphrase or recovery key (see [`crypt`]:
//! keybags, KEK and VEK unwrapping, AES-XTS), sealed system volumes are read
//! through their hashed trees and file extent tree; both are never written.
//! Fusion containers need their second device.
//!
//! Writing (see [`write`]) is copy-on-write: each operation builds new
//! file-system tree, object map and extent reference nodes, updates the
//! space manager and writes a new checkpoint; the container superblock in
//! the next descriptor slot is the single commit point.

#[path = "fs_apfs_compress.rs"]
mod compress;
#[path = "fs_apfs_container.rs"]
mod container;
#[path = "fs_apfs_crypt.rs"]
mod crypt;
#[path = "fs_apfs_obj.rs"]
mod obj;
#[path = "fs_apfs_unicode.rs"]
mod unicode;
#[path = "fs_apfs_zbm.rs"]
mod zbm;
#[path = "fs_apfs_unidata.rs"]
#[rustfmt::skip]
mod unidata;
#[path = "fs_apfs_btree.rs"]
mod btree;
#[path = "fs_apfs_ops.rs"]
mod ops;
#[path = "fs_apfs_volume.rs"]
mod volume;
#[path = "fs_apfs_write.rs"]
mod write;

use crate::disk::DiskSource;
use crate::fs_core::{Entry, FileSystem, FsError, FsInfo, Result};
use crate::fs_engine::Engine;
use container::Container;
use obj::*;
use volume::{Inode, Volume};

/// Name of the folder that shows the snapshots of a volume.
pub const SNAPSHOT_DIR: &str = ".snapshots";

/// Opens the APFS container at `base`. With `writable`, writes are accepted
/// only when every feature in use is one the writer keeps consistent;
/// otherwise the engine is read-only and says why.
pub fn open(src: Box<dyn DiskSource>, base: u64, writable: bool) -> Result<Box<dyn Engine>> {
    Ok(Box::new(ApfsFs::open(src, base, writable)?))
}

/// Opens a Fusion container with its tier 2 device.
pub fn open_fusion(
    src: Box<dyn DiskSource>,
    base: u64,
    tier2: Box<dyn DiskSource>,
    tier2_base: u64,
    writable: bool,
) -> Result<Box<dyn Engine>> {
    Ok(Box::new(ApfsFs::open_with(src, base, Some((tier2, tier2_base)), writable)?))
}

/// The Fusion UUID of the main device of the container at `base`, when the
/// container is a Fusion one (its tier 2 device carries the same UUID with
/// the lowest bit of the last byte set).
pub fn fusion_main_uuid(src: &dyn DiskSource, base: u64) -> Option<[u8; 16]> {
    let b = fusion_header(src, base)?;
    (b[0x500 + 15] & 1 == 0).then(|| b[0x500..0x510].try_into().expect("16"))
}

/// Whether the device at `offset` of `src` is the tier 2 device of the
/// Fusion container whose main device has this UUID.
pub fn is_fusion_tier2(src: &dyn DiskSource, offset: u64, uuid: &[u8; 16]) -> bool {
    let Some(b) = fusion_header(src, offset) else { return false };
    b[0x500..0x50F] == uuid[..15] && b[0x50F] == uuid[15] | 1
}

fn fusion_header(src: &dyn DiskSource, at: u64) -> Option<Vec<u8>> {
    let mut b = vec![0u8; 4096];
    (matches!(src.read_at(at, &mut b), Ok(4096))
        && &b[32..36] == b"NXSB"
        && u64::from_le_bytes(b[0x40..0x48].try_into().ok()?) & container::NX_INCOMPAT_FUSION != 0)
        .then_some(b)
}

pub struct ApfsFs {
    pub(crate) c: Container,
    pub(crate) vols: Vec<Volume>,
    /// Folder names of the volumes (used when there are several).
    pub(crate) names: Vec<String>,
    pub(crate) writable: bool,
    /// Why writes are refused (None when writable).
    pub(crate) refusal: Option<String>,
    /// Writing was asked for when opening (a refusal then deserves a warning;
    /// a volume opened read-only on request does not).
    asked_write: bool,
    pub(crate) warnings: Vec<String>,
}

/// Where a path leads: a volume (or snapshot), an inode, and the name.
pub(crate) enum Place<'a> {
    /// The list of volumes (several volumes, path "/").
    Top,
    /// The snapshot folder of a volume.
    SnapDir(&'a Volume),
    Node(&'a Volume, Inode),
}

impl ApfsFs {
    pub fn open(src: Box<dyn DiskSource>, base: u64, writable: bool) -> Result<ApfsFs> {
        Self::open_with(src, base, None, writable)
    }

    pub fn open_with(
        src: Box<dyn DiskSource>,
        base: u64,
        tier2: Option<(Box<dyn DiskSource>, u64)>,
        writable: bool,
    ) -> Result<ApfsFs> {
        let c = container::open_with(src, base, tier2)?;
        let mut fs = ApfsFs {
            c,
            vols: Vec::new(),
            names: Vec::new(),
            writable: false,
            refusal: None,
            asked_write: writable,
            warnings: Vec::new(),
        };
        fs.load_volumes()?;
        fs.refusal = Some("the volume was opened read-only".into());
        if writable {
            match write::check_writable(&fs) {
                Ok(()) => {
                    fs.writable = true;
                    fs.refusal = None;
                }
                Err(why) => fs.refusal = Some(why),
            }
        }
        Ok(fs)
    }

    /// (Re)reads the volumes of the current checkpoint.
    pub(crate) fn load_volumes(&mut self) -> Result<()> {
        let c = &self.c;
        let max = (c.nx_u32(0xb4) as usize).min(100);
        let mut vols = Vec::new();
        let mut warnings = Vec::new();
        for i in 0..max {
            let oid = c.nx_u64(0xb8 + 8 * i);
            if oid == 0 {
                continue;
            }
            match Volume::load(c, oid) {
                Ok(v) => vols.push(v),
                Err(e) => warnings.push(format!("volume {oid:#x} cannot be read: {e}")),
            }
        }
        if vols.is_empty() {
            return Err(FsError::BadImage(
                warnings
                    .pop()
                    .unwrap_or_else(|| "the container has no volumes".into()),
            ));
        }
        if let Some(why) = &c.fell_back {
            warnings.push(format!("a newer checkpoint was skipped: {why}"));
        }
        for v in &vols {
            if let Some(why) = &v.unreadable {
                warnings.push(why.clone());
            }
        }
        let mut names: Vec<String> = Vec::new();
        for (i, v) in vols.iter().enumerate() {
            let mut n: String = v
                .name
                .chars()
                .map(|ch| if ch == '/' || ch == '\0' { '_' } else { ch })
                .collect();
            if n.is_empty() || n == "." {
                n = format!("Volume {}", i + 1);
            }
            let mut cand = n.clone();
            let mut k = 2;
            while names.iter().any(|x| x == &cand) {
                cand = format!("{n} ({k})");
                k += 1;
            }
            names.push(cand);
        }
        self.vols = vols;
        self.names = names;
        self.warnings = warnings;
        Ok(())
    }

    fn multi(&self) -> bool {
        self.vols.len() > 1
    }

    /// Splits a path into (volume index, remaining components).
    pub(crate) fn route(&self, path: &str) -> Result<(Option<usize>, Vec<String>)> {
        let mut comps = crate::fs_core::split_path(path)?;
        if !self.multi() {
            return Ok((Some(0), comps));
        }
        if comps.is_empty() {
            return Ok((None, comps));
        }
        let first = comps.remove(0);
        let i = self
            .names
            .iter()
            .position(|n| *n == first)
            .ok_or_else(|| FsError::NotFound(path.to_string()))?;
        Ok((Some(i), comps))
    }

    /// Resolves a path to the place it names.
    pub(crate) fn place(&self, path: &str) -> Result<Place<'_>> {
        let (vi, comps) = self.route(path)?;
        let Some(vi) = vi else {
            return Ok(Place::Top);
        };
        let mut vol = &self.vols[vi];
        vol.check_readable()?;
        let mut rest: &[String] = &comps;
        if !vol.snapshots.is_empty() && rest.first().map(String::as_str) == Some(SNAPSHOT_DIR) {
            let real = vol.lookup(&self.c, volume::ROOT_DIR_INO, SNAPSHOT_DIR.as_bytes())?;
            if real.is_none() {
                if rest.len() == 1 {
                    return Ok(Place::SnapDir(vol));
                }
                let s = vol
                    .snapshots
                    .iter()
                    .find(|s| s.0 == rest[1])
                    .ok_or_else(|| FsError::NotFound(path.to_string()))?;
                vol = &s.2;
                vol.check_readable()?;
                rest = &rest[2..];
            }
        }
        let mut ino = vol.inode(&self.c, volume::ROOT_DIR_INO)?;
        for (i, name) in rest.iter().enumerate() {
            if !ino.is_dir() {
                return Err(FsError::NotADirectory(rest[..i].join("/")));
            }
            let d = vol
                .lookup(&self.c, ino.ino, name.as_bytes())?
                .ok_or_else(|| FsError::NotFound(path.to_string()))?;
            ino = vol.inode(&self.c, d.ino)?;
        }
        Ok(Place::Node(vol, ino))
    }

    /// The folder statistics record a path counts in: (children, bytes,
    /// chained record, generation), None when its folder keeps none.
    pub fn dir_stats(&self, path: &str) -> Result<Option<(u64, u64, u64, u64)>> {
        let Place::Node(vol, ino) = self.place(path)? else {
            return Ok(None);
        };
        let key = volume::xfields(&ino.raw, 0x5c)
            .into_iter()
            .find(|x| x.0 == volume::INO_EXT_DIR_STATS_KEY && x.2.len() >= 8)
            .map(|x| u64::from_le_bytes(x.2[..8].try_into().unwrap()));
        let Some(k) = key else { return Ok(None) };
        let v = vol.get(&self.c, &key_bytes(k, T_DIR_STATS))?;
        Ok(v.filter(|v| v.len() == 32).map(|v| {
            let g = |o: usize| u64::from_le_bytes(v[o..o + 8].try_into().unwrap());
            (g(0), g(8), g(16), g(24))
        }))
    }

    /// The purgeable flags macOS keeps for a path (urgency and type, the
    /// number `apfs.util -Z` prints), None when it is not purgeable.
    pub fn purgeable(&self, path: &str) -> Result<Option<u16>> {
        let Place::Node(vol, ino) = self.place(path)? else {
            return Ok(None);
        };
        if ino.internal_flags & ops::INODE_IS_PURGEABLE == 0 {
            return Ok(None);
        }
        Ok(vol
            .children(&self.c, ops::PURGEABLE_DIR_INO)?
            .into_iter()
            .find(|d| d.ino == ino.ino)
            .map(|d| d.flags))
    }

    /// The inode's internal flags (`INODE_*`) of a path.
    pub fn inode_flags(&self, path: &str) -> Result<u64> {
        match self.place(path)? {
            Place::Node(_, ino) => Ok(ino.internal_flags),
            _ => Ok(0),
        }
    }

    /// Like [`purgeable`](Self::purgeable), with what the inode itself keeps:
    /// whether it is flagged as wanting to be purgeable (a file with several
    /// names) and the purgeable flags field macOS then adds.
    pub fn purgeable_inode(&self, path: &str) -> Result<Option<(bool, Option<u64>)>> {
        let Place::Node(_, ino) = self.place(path)? else {
            return Ok(None);
        };
        if ino.internal_flags & ops::INODE_IS_PURGEABLE == 0 {
            return Ok(None);
        }
        let x = volume::xfields(&ino.raw, 0x5c)
            .into_iter()
            .find(|x| x.0 == ops::INO_EXT_PURGEABLE && x.2.len() >= 8)
            .map(|x| u64::from_le_bytes(x.2[..8].try_into().unwrap()));
        Ok(Some((ino.internal_flags & ops::INODE_WANTS_PURGEABLE != 0, x)))
    }

    /// The u32 shown as inode number: the APFS id folded to 32 bits, with
    /// the volume index mixed in when there are several volumes.
    fn inode_number(&self, vol: &Volume, ino: u64) -> u32 {
        let folded = (ino ^ (ino >> 32)) as u32;
        if !self.multi() {
            return folded;
        }
        let vi = self.vols.iter().position(|v| v.oid == vol.oid).unwrap_or(0) as u32;
        folded ^ (vi << 27)
    }

    fn entry_of(&self, vol: &Volume, name: String, ino: &Inode) -> Entry {
        let size = if ino.is_symlink() {
            vol.link_target(&self.c, ino.ino)
                .map_or(0, |t| t.len() as u64)
        } else if ino.is_dir() {
            0
        } else {
            vol.file_size(&self.c, ino)
        };
        let marks = u8::from(ino.bsd_flags & (volume::UF_IMMUTABLE | volume::SF_IMMUTABLE) != 0)
            | (u8::from(ino.bsd_flags & (volume::UF_APPEND | volume::SF_APPEND) != 0) << 1);
        Entry {
            name,
            inode: self.inode_number(vol, ino.ino),
            is_dir: ino.is_dir(),
            is_symlink: ino.is_symlink(),
            size,
            mode: u32::from(ino.mode),
            marks,
        }
    }

    fn dir_entry(name: String, inode: u32) -> Entry {
        Entry {
            name,
            inode,
            is_dir: true,
            is_symlink: false,
            size: 0,
            mode: 0o040555,
            marks: 0,
        }
    }

    /// Every record of the file-system tree of each volume, one per line
    /// (type, id, key and value in hex), plus the superblock counters: a
    /// diagnostic for comparing volumes.
    pub fn debug_dump(&self) -> String {
        let mut out = String::new();
        for v in &self.vols {
            let sb = &v.sb;
            out += &format!(
                "volume '{}' xid {} files {} dirs {} symlinks {} other {} next_obj {} alloc {} alloced {} freed {} root {:#x}\n",
                v.name,
                header(sb).xid,
                le64(sb, 0xb8),
                le64(sb, 0xc0),
                le64(sb, 0xc8),
                le64(sb, 0xd0),
                le64(sb, 0xb0),
                le64(sb, 0x58),
                le64(sb, 0xe0),
                le64(sb, 0xe8),
                v.root_oid
            );
            if v.unreadable.is_some() {
                continue;
            }
            let start = [0u8; 8];
            let hashed = v.hashed;
            let _ = self.c.scan(
                v.root_oid,
                &|o| v.resolve(&self.c, o),
                &|k| cat_cmp(k, &start, hashed),
                &mut |k, val| {
                    let (id, t) = key_head(k);
                    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
                    out += &format!("  t{t:<2} {id:<6} k={} v={}\n", hex(&k[8..]), hex(val));
                    Ok(true)
                },
            );
        }
        out
    }

    pub(crate) fn refuse(&self) -> Result<()> {
        match &self.refusal {
            None => Ok(()),
            Some(why) => Err(FsError::WriteRefused(format!("apfs: {why}"))),
        }
    }
}

impl FileSystem for ApfsFs {
    fn locked(&self) -> Vec<crate::fs_core::LockedPart> {
        self.vols
            .iter()
            .filter(|v| v.encrypted && v.key_slot.is_none())
            .flat_map(|v| crypt::locked_parts(&self.c, &v.name, &v.uuid))
            .collect()
    }

    fn unlock(&mut self, part: &str, secret: &str) -> Result<()> {
        let (uuid, key) = crypt::unlock_part(&self.c, part, secret)?;
        if !self.vols.iter().any(|v| v.uuid == uuid && v.encrypted) {
            return Err(FsError::NotFound(format!("no locked part '{part}'")));
        }
        self.c.add_key(uuid, key.as_bytes())?;
        drop(key);
        self.load_volumes()?;
        // What stops writes now is the encryption itself, not the lock.
        if self.asked_write {
            self.refusal = Some("the volume was opened read-only".into());
            match write::check_writable(self) {
                Ok(()) => {
                    self.writable = true;
                    self.refusal = None;
                }
                Err(why) => {
                    self.writable = false;
                    self.refusal = Some(why);
                }
            }
        }
        Ok(())
    }

    fn info(&self) -> FsInfo {
        let c = &self.c;
        let mut features = Vec::new();
        let mut unknown = Vec::new();
        let nx_incompat = c.nx_u64(0x40);
        if nx_incompat & container::NX_INCOMPAT_VERSION2 != 0 {
            features.push("apfs-v2".to_string());
        }
        if nx_incompat & !(container::NX_INCOMPAT_VERSION1 | container::NX_INCOMPAT_VERSION2) != 0 {
            unknown.push(format!(
                "container incompat {:#x}",
                nx_incompat & !(container::NX_INCOMPAT_VERSION1 | container::NX_INCOMPAT_VERSION2)
            ));
        }
        features.push(format!("volumes: {}", self.vols.len()));
        for v in &self.vols {
            let mut f = Vec::new();
            if v.fold {
                f.push("case-insensitive");
            } else if v.hashed {
                f.push("normalization-insensitive");
            } else {
                f.push("case-sensitive");
            }
            if v.unreadable.is_some() {
                f.push("unreadable");
            }
            if v.sealed {
                f.push("sealed");
            }
            if v.encrypted {
                f.push(if v.key_slot.is_some() {
                    "encrypted (unlocked, read only)"
                } else {
                    "encrypted (locked)"
                });
            }
            let snaps = if v.snapshots.is_empty() {
                String::new()
            } else {
                format!(", {} snapshots", v.snapshots.len())
            };
            features.push(format!("{}: {}{}", v.name, f.join(", "), snaps));
            if v.incompat & !volume::INCOMPAT_KNOWN != 0 {
                unknown.push(format!(
                    "{} incompat {:#x}",
                    v.name,
                    v.incompat & !volume::INCOMPAT_KNOWN
                ));
            }
        }
        let mut warnings = self.warnings.clone();
        for v in self.vols.iter().filter(|v| v.sealed) {
            if let Some(w) = v.seal_note(c) {
                warnings.push(w);
            }
        }
        if let Some(why) = &self.refusal
            && self.asked_write
        {
            warnings.push(format!("writes refused: {why}"));
        }
        let free = c
            .ephemeral(c.nx_u64(0x98))
            .map_or(0, |sm| le64(&sm.data, 0x48));
        FsInfo {
            kind: "apfs".into(),
            label: self
                .vols
                .iter()
                .map(|v| v.name.clone())
                .collect::<Vec<_>>()
                .join(", "),
            uuid: if self.multi() {
                uuid_str(&c.nxsb[0x48..0x58])
            } else {
                uuid_str(&self.vols[0].sb[0xf0..0x100])
            },
            block_size: c.bs as u64,
            block_count: c.block_count,
            free_blocks: free,
            free_inodes: 0,
            features,
            unknown_features: unknown,
            needs_journal_recovery: false,
            warnings,
        }
    }

    fn lookup(&self, path: &str) -> Result<Entry> {
        let comps = crate::fs_core::split_path(path)?;
        let name = comps.last().cloned().unwrap_or_else(|| "/".into());
        match self.place(path)? {
            Place::Top => Ok(Self::dir_entry(name, 1)),
            Place::SnapDir(_) => Ok(Self::dir_entry(name, 1)),
            Place::Node(vol, ino) => Ok(self.entry_of(vol, name, &ino)),
        }
    }

    fn list(&self, path: &str) -> Result<Vec<Entry>> {
        match self.place(path)? {
            Place::Top => Ok(self
                .names
                .iter()
                .zip(&self.vols)
                .map(|(n, v)| {
                    let mut e = Self::dir_entry(n.clone(), self.inode_number(v, 2));
                    e.mode = 0o040755;
                    e
                })
                .collect()),
            Place::SnapDir(vol) => Ok(vol
                .snapshots
                .iter()
                .map(|s| Self::dir_entry(s.0.clone(), (s.1 & 0xffff_ffff) as u32))
                .collect()),
            Place::Node(vol, ino) => {
                if !ino.is_dir() {
                    return Err(FsError::NotADirectory(path.to_string()));
                }
                let mut out = Vec::new();
                for d in vol.children(&self.c, ino.ino)? {
                    let name = String::from_utf8_lossy(&d.name).into_owned();
                    {
                        let child = vol.inode(&self.c, d.ino)?;
                        out.push(self.entry_of(vol, name, &child))
                    }
                }
                if ino.ino == volume::ROOT_DIR_INO
                    && !vol.snapshots.is_empty()
                    && !out.iter().any(|e| e.name == SNAPSHOT_DIR)
                {
                    out.push(Self::dir_entry(SNAPSHOT_DIR.into(), 1));
                }
                Ok(out)
            }
        }
    }

    fn read_file(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let Place::Node(vol, ino) = self.place(path)? else {
            return Err(FsError::NotAFile(path.to_string()));
        };
        if ino.is_dir() {
            return Err(FsError::NotAFile(path.to_string()));
        }
        if ino.is_symlink() {
            let t = vol.link_target(&self.c, ino.ino)?;
            if offset >= t.len() as u64 {
                return Ok(0);
            }
            let n = buf.len().min(t.len() - offset as usize);
            buf[..n].copy_from_slice(&t[offset as usize..offset as usize + n]);
            return Ok(n);
        }
        vol.read_inode_data(&self.c, &ino, offset, buf)
    }

    fn read_file_all(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let e = self.lookup(path)?;
        if e.is_dir {
            return Err(FsError::NotAFile(path.to_string()));
        }
        if e.size > limit {
            return Err(FsError::Unsupported(format!(
                "file is larger than the {limit} byte limit"
            )));
        }
        let mut out = vec![0u8; e.size as usize];
        let mut done = 0;
        while done < out.len() {
            let n = self.read_file(path, done as u64, &mut out[done..])?;
            if n == 0 {
                break;
            }
            done += n;
        }
        out.truncate(done);
        Ok(out)
    }
}

impl Engine for ApfsFs {
    fn kind_name(&self) -> &'static str {
        "apfs"
    }

    fn writable(&self) -> bool {
        self.writable
    }

    fn write_blockers(&self) -> Vec<crate::fs_engine::WriteBlock> {
        write::write_blocks(self)
            .into_iter()
            .map(crate::fs_engine::WriteBlock::general)
            .collect()
    }

    fn write_from(&mut self, path: &str, len: u64, data: &mut dyn std::io::Read) -> Result<()> {
        self.change(&[path], |t, p| t.write_file(&p[0], len, data))
    }

    fn make_dir(&mut self, path: &str) -> Result<()> {
        self.change(&[path], |t, p| t.make_dir(&p[0]))
    }

    fn delete(&mut self, path: &str, recursive: bool) -> Result<()> {
        self.change(&[path], |t, p| t.delete(&p[0], recursive))
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.change(&[from, to], |t, p| t.rename(&p[0], &p[1]))
    }

    fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        self.change(&[from, to], |t, p| t.rename_over(&p[0], &p[1]))
    }

    fn hard_link(&mut self, existing: &str, new: &str) -> Result<()> {
        self.change(&[existing, new], |t, p| t.hard_link(&p[0], &p[1]))
    }

    fn symlink(&mut self, path: &str, to: &str) -> Result<()> {
        self.change(&[path], |t, p| t.symlink(&p[0], to))
    }

    fn set_permissions(&mut self, path: &str, mode: u16) -> Result<()> {
        self.change(&[path], |t, p| t.set_permissions(&p[0], mode))
    }

    fn set_owner(&mut self, path: &str, uid: u32, gid: u32) -> Result<()> {
        self.change(&[path], |t, p| t.set_owner(&p[0], uid, gid))
    }

    fn ownership(&self, path: &str) -> Result<(u16, u32, u32)> {
        match self.place(path)? {
            Place::Node(_, ino) => Ok((ino.mode, ino.uid, ino.gid)),
            _ => Ok((0o040555, 0, 0)),
        }
    }

    fn protection(&self, path: &str) -> Result<(bool, bool)> {
        let e = self.lookup(path)?;
        Ok((e.marks & 1 != 0, e.marks & 2 != 0))
    }

    fn set_protection(&mut self, path: &str, immutable: bool, append: bool) -> Result<()> {
        self.change(&[path], |t, p| t.set_protection(&p[0], immutable, append))
    }

    fn attributes(&self, path: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let Place::Node(vol, ino) = self.place(path)? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for (name, data) in vol.xattrs(&self.c, ino.ino)? {
            if name == volume::SYMLINK_XATTR {
                continue;
            }
            out.push((name, vol.xattr_value(&self.c, &data)?));
        }
        // the POSIX view of the macOS ACL, as the other file systems show theirs
        if let Some((_, raw)) = out.iter().find(|(n, _)| n == "com.apple.system.Security") {
            if let Ok(acl) = crate::fs_kauth::decode(raw) {
                let p = crate::fs_kauth::to_posix(&acl, u32::from(ino.mode), ino.is_dir());
                if let Some(a) = p.access {
                    out.push((ops::POSIX_ACL_ACCESS.to_string(), a));
                }
                if let Some(d) = p.default {
                    out.push((ops::POSIX_ACL_DEFAULT.to_string(), d));
                }
            }
        }
        Ok(out)
    }

    fn set_attribute(&mut self, path: &str, name: &str, value: Option<&[u8]>) -> Result<()> {
        self.change(&[path], |t, p| t.set_attribute(&p[0], name, value))
    }
}
