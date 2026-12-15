//! fs_engine — the common interface of the engines added after ext4 and
//! btrfs (HFS+, F2FS, XFS, UFS1/2, APFS, ZFS) and the registry that opens
//! them by the kind name `disk::probe` returns.
//!
//! An engine always reads. It writes only when it was opened writable and
//! every feature the volume uses is one the engine knows how to keep
//! consistent; otherwise each write method refuses with
//! `FsError::WriteRefused` and the volume is never touched. The defaults
//! below describe a read-only engine, so a format starts by implementing
//! `FileSystem` plus `kind_name` and adds writing on top.

use crate::disk::DiskSource;
use crate::fs_core::{FileSystem, FsError, Result};
use std::io::Read;

/// The part of the volume information that a blocking reason belongs to (the
/// information window draws it in red).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockItem {
    /// The volume as a whole.
    General,
    /// The journal or log state.
    Journal,
    /// A feature the volume declares (by the name shown in the list).
    Feature(String),
}

/// One reason a volume does not accept writes. A volume can have several.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteBlock {
    /// The engine's English message (translated when shown).
    pub why: String,
    /// Where it shows in the volume information.
    pub item: BlockItem,
    /// The volume is dirty (not cleanly closed), as opposed to unsupported.
    pub dirty: bool,
}

impl WriteBlock {
    /// A reason about the volume as a whole.
    pub fn general(why: impl Into<String>) -> WriteBlock {
        WriteBlock { why: why.into(), item: BlockItem::General, dirty: false }
    }

    /// A dirty volume: the log or journal holds changes, or it was not closed.
    pub fn dirty(why: impl Into<String>) -> WriteBlock {
        WriteBlock { why: why.into(), item: BlockItem::Journal, dirty: true }
    }

    /// The volume has no journal where writing needs one.
    pub fn no_journal(why: impl Into<String>) -> WriteBlock {
        WriteBlock { why: why.into(), item: BlockItem::Journal, dirty: false }
    }

    /// A reason that comes from one feature of the volume.
    pub fn feature(name: impl Into<String>, why: impl Into<String>) -> WriteBlock {
        WriteBlock { why: why.into(), item: BlockItem::Feature(name.into()), dirty: false }
    }

    /// The error a write returns for this reason.
    pub fn error(&self) -> FsError {
        if self.dirty {
            FsError::Dirty(self.why.clone())
        } else {
            FsError::WriteRefused(self.why.clone())
        }
    }
}

/// Read and write interface shared by the newer engines. The method names
/// and meanings are those of `Ext4Fs` and `BtrfsFs`, so the application
/// drives every engine with the same calls.
/// What a path is, in a volume that has datasets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatasetKind {
    Filesystem,
    Snapshot,
}

/// A dataset or snapshot found at a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatasetInfo {
    /// `pool/fs` or `pool/fs@snap`.
    pub name: String,
    pub kind: DatasetKind,
    pub encrypted: bool,
    /// The root dataset of the pool (it is never destroyed).
    pub is_pool_root: bool,
}

pub trait Engine: FileSystem + Send {
    /// Short name shown in the status bar ("xfs", "hfs+", "ufs2"...).
    fn kind_name(&self) -> &'static str;

    /// Whether this engine accepts writes on this volume.
    fn writable(&self) -> bool {
        false
    }

    /// Every reason this volume cannot be written, whether it was opened for
    /// writing or not (empty when it could be). The messages are the ones the
    /// engine refuses with.
    fn write_blockers(&self) -> Vec<WriteBlock> {
        Vec::new()
    }

    /// Creates or replaces the file at `path` with `len` bytes from `data`,
    /// as one atomic change: after a power cut the volume holds either the
    /// old file or the whole new one.
    fn write_from(&mut self, path: &str, _len: u64, _data: &mut dyn Read) -> Result<()> {
        Err(refused(self.kind_name(), path))
    }

    /// What a path is in a volume with datasets (ZFS): a filesystem root
    /// or a snapshot folder; None elsewhere.
    fn dataset_info(&self, _path: &str) -> Option<DatasetInfo> {
        None
    }

    /// Creates a child filesystem `name` of the dataset at `parent_path`,
    /// with properties (`name`, `value` as `zfs create -o` takes them).
    fn create_dataset(
        &mut self,
        parent_path: &str,
        _name: &str,
        _props: &[(String, String)],
    ) -> Result<()> {
        Err(refused(self.kind_name(), parent_path))
    }

    /// Like `create_dataset`, for a new encryption root (`encryption=`,
    /// `keyformat=` ...): `secret` is the passphrase, or the key in
    /// hexadecimal, that wraps the keys of the new dataset.
    fn create_encrypted_dataset(
        &mut self,
        parent_path: &str,
        _name: &str,
        _props: &[(String, String)],
        _secret: &str,
    ) -> Result<()> {
        Err(refused(self.kind_name(), parent_path))
    }

    /// Takes the snapshot `name` of the dataset at `path` (and of every
    /// dataset below it with `recursive`), in one commit.
    fn snapshot_dataset(&mut self, path: &str, _name: &str, _recursive: bool) -> Result<()> {
        Err(refused(self.kind_name(), path))
    }

    /// Clones the snapshot at `snap_path` as `name` below the dataset at
    /// `parent_path`.
    fn clone_snapshot(
        &mut self,
        snap_path: &str,
        _parent_path: &str,
        _name: &str,
        _props: &[(String, String)],
    ) -> Result<()> {
        Err(refused(self.kind_name(), snap_path))
    }

    /// Destroys the dataset or snapshot at `path` (with `recursive`: what
    /// is below it too).
    fn destroy_dataset(&mut self, path: &str, _recursive: bool) -> Result<()> {
        Err(refused(self.kind_name(), path))
    }

    /// Destroys the snapshot at `path` the deferred way (`zfs destroy -d`):
    /// one with holds or clones is only marked and goes when the last of
    /// them does. True when it is gone now.
    fn destroy_snapshot_deferred(&mut self, path: &str) -> Result<bool> {
        Err(refused(self.kind_name(), path))
    }

    /// Puts a user hold named `tag` on the snapshot at `path`.
    fn hold_snapshot(&mut self, path: &str, _tag: &str) -> Result<()> {
        Err(refused(self.kind_name(), path))
    }

    /// Takes the user hold `tag` off the snapshot at `path`; true when that
    /// finished a deferred destruction.
    fn release_snapshot(&mut self, path: &str, _tag: &str) -> Result<bool> {
        Err(refused(self.kind_name(), path))
    }

    /// Creates an empty folder.
    fn make_dir(&mut self, path: &str) -> Result<()> {
        Err(refused(self.kind_name(), path))
    }

    /// Deletes a file, link or (with `recursive`) a folder and everything in it.
    fn delete(&mut self, path: &str, _recursive: bool) -> Result<()> {
        Err(refused(self.kind_name(), path))
    }

    /// Renames or moves an entry inside the volume. Refuses with
    /// `FsError::WriteRefused("'name' already exists")` when the destination
    /// exists (an existing folder is handled by the caller, which names the
    /// destination inside it); it never replaces anything.
    fn rename(&mut self, from: &str, _to: &str) -> Result<()> {
        Err(refused(self.kind_name(), from))
    }

    /// Like `rename`, but a file (or link) at the destination is replaced by
    /// the moved entry, as one atomic change: after a power cut the volume
    /// holds either the old destination or the new one, never neither. Only
    /// called after the user confirmed the replacement. Still refused:
    /// an immutable or append-only destination, a folder over a file or a
    /// file over a folder, a folder over a non-empty folder, and a folder
    /// moved into itself. Renaming an entry onto another name of the same
    /// file does nothing.
    fn rename_over(&mut self, from: &str, _to: &str) -> Result<()> {
        Err(refused(self.kind_name(), from))
    }

    /// Creates a hard link `new` to the file `existing`.
    fn hard_link(&mut self, existing: &str, _new: &str) -> Result<()> {
        Err(refused(self.kind_name(), existing))
    }

    /// Whether `reflink` can work on this volume (a copy inside the volume
    /// that shares the data blocks).
    fn supports_reflink(&self) -> bool {
        false
    }

    /// Creates `new` as a copy of the file `existing` that shares its data
    /// blocks (copy-on-write), inside the same volume.
    fn reflink(&mut self, existing: &str, _new: &str) -> Result<()> {
        Err(refused(self.kind_name(), existing))
    }

    /// Creates a symbolic link at `path` pointing to `to`.
    fn symlink(&mut self, path: &str, _to: &str) -> Result<()> {
        Err(refused(self.kind_name(), path))
    }

    /// Sets the permission bits (0o7777).
    fn set_permissions(&mut self, path: &str, _mode: u16) -> Result<()> {
        Err(refused(self.kind_name(), path))
    }

    /// Sets the numeric owner and group.
    fn set_owner(&mut self, path: &str, _uid: u32, _gid: u32) -> Result<()> {
        Err(refused(self.kind_name(), path))
    }

    /// Mode (with the type bits), uid and gid.
    fn ownership(&self, path: &str) -> Result<(u16, u32, u32)> {
        let e = self.lookup(path)?;
        Ok((e.mode as u16, 0, 0))
    }

    /// What the properties window may offer for this format: formats that
    /// keep no modes, owners or marks switch those parts off.
    fn property_caps(&self) -> PropCaps {
        PropCaps::ALL
    }

    /// (immutable, append-only) marks; formats without them report none.
    fn protection(&self, path: &str) -> Result<(bool, bool)> {
        self.lookup(path).map(|_| (false, false))
    }

    /// Sets or clears the marks.
    fn set_protection(&mut self, path: &str, _immutable: bool, _append: bool) -> Result<()> {
        Err(refused(self.kind_name(), path))
    }

    /// Extended attributes as (full name, value).
    fn attributes(&self, path: &str) -> Result<Vec<(String, Vec<u8>)>> {
        self.lookup(path).map(|_| Vec::new())
    }

    /// Sets (`Some`) or removes (`None`) an extended attribute.
    fn set_attribute(&mut self, path: &str, _name: &str, _value: Option<&[u8]>) -> Result<()> {
        Err(refused(self.kind_name(), path))
    }
}

/// Which parts of the properties window a format has: permission bits,
/// owner and group, the immutable mark (a BSD or macOS "locked"/`uchg`, a
/// Linux `chattr +i`), the append-only mark and extended attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PropCaps {
    pub modes: bool,
    pub owner: bool,
    pub immutable: bool,
    pub append: bool,
    pub xattrs: bool,
}

impl PropCaps {
    /// Everything (the POSIX-like formats).
    pub const ALL: PropCaps = PropCaps {
        modes: true,
        owner: true,
        immutable: true,
        append: true,
        xattrs: true,
    };
}

pub use crate::fs_core::{LockedPart, SecretKind};

/// The refusal of a write the engine does not perform.
pub fn refused(kind: &str, path: &str) -> FsError {
    FsError::WriteRefused(format!("{kind}: this volume is open read-only ({path})"))
}

/// Kind names (as `disk::probe` returns them) opened through this registry.
pub const KINDS: &[&str] = &["xfs", "f2fs", "hfsplus", "hfs", "ufs", "apfs", "zfs", "romfs", "reiserfs", "reiser4"];

/// Whether `kind` is opened through this registry.
pub fn handles(kind: &str) -> bool {
    KINDS.contains(&kind)
}

/// Opens the volume of `kind` at `base`. `None` when the kind is not one of
/// this registry's.
pub fn open(
    kind: &str,
    src: Box<dyn DiskSource>,
    base: u64,
    writable: bool,
) -> Option<Result<Box<dyn Engine>>> {
    Some(match kind {
        "xfs" => crate::fs_xfs::open(src, base, writable),
        "f2fs" => crate::fs_f2fs::open(src, base, writable),
        "hfsplus" => crate::fs_hfsplus::open(src, base, writable),
        "hfs" => crate::fs_hfs::open(src, base, writable),
        "ufs" => crate::fs_ufs::open(src, base, writable),
        "apfs" => crate::fs_apfs::open(src, base, writable),
        "zfs" => crate::fs_zfs::open(src, base, writable),
        "romfs" => crate::fs_romfs::open(src, base, writable),
        "reiserfs" => crate::fs_reiserfs::open(src, base, writable),
        "reiser4" => crate::fs_reiser4::open(src, base, writable),
        _ => return None,
    })
}

#[cfg(test)]
mod caps_tests {
    use super::PropCaps;

    #[test]
    fn everything_is_offered_by_default() {
        let c = PropCaps::ALL;
        assert!(c.modes && c.owner && c.immutable && c.append && c.xattrs);
    }
}
