//! fs_core — shared types for the filesystem access layers (errors, metadata, entries, the `FileSystem` trait).
//!
//! Implemented by the read/write layers (fs_ext4, fs_btrfs).

use std::fmt;

/// Errors produced by the filesystem access layers.
#[derive(Debug)]
pub enum FsError {
    /// I/O error on the data source (image or raw device).
    Io(std::io::Error),
    /// The data does not look like a valid filesystem.
    BadImage(String),
    /// Valid filesystem, but with a feature unsupported in this version.
    Unsupported(String),
    /// "Dirty" filesystem: needs journal replay before normal use.
    Dirty(String),
    /// Inconsistent on-disk structure (detected corruption).
    Corrupt(String),
    /// Nonexistent path.
    NotFound(String),
    /// Directory operation applied to a non-directory.
    NotADirectory(String),
    /// File operation applied to a non-file.
    NotAFile(String),
    /// Write refused for safety (precondition not met).
    WriteRefused(String),
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FsError::Io(e) => write!(f, "I/O error: {}", e),
            FsError::BadImage(m) => write!(f, "invalid image/device: {}", m),
            FsError::Unsupported(m) => write!(f, "unsupported feature: {}", m),
            FsError::Dirty(m) => write!(f, "filesystem needs recovery (journal replay): {}", m),
            FsError::Corrupt(m) => write!(f, "corrupted structure: {}", m),
            FsError::NotFound(p) => write!(f, "not found: {}", p),
            FsError::NotADirectory(p) => write!(f, "not a directory: {}", p),
            FsError::NotAFile(p) => write!(f, "not a regular file: {}", p),
            FsError::WriteRefused(m) => write!(f, "write refused for safety: {}", m),
        }
    }
}

impl std::error::Error for FsError {}

impl From<std::io::Error> for FsError {
    fn from(e: std::io::Error) -> Self {
        FsError::Io(e)
    }
}

impl From<String> for FsError {
    fn from(m: String) -> Self {
        FsError::Unsupported(m)
    }
}

impl From<&str> for FsError {
    fn from(m: &str) -> Self {
        FsError::Unsupported(m.into())
    }
}

pub type Result<T> = std::result::Result<T, FsError>;

/// General filesystem metadata.
#[derive(Debug, Clone)]
pub struct FsInfo {
    pub kind: String,
    pub label: String,
    pub uuid: String,
    pub block_size: u64,
    pub block_count: u64,
    pub free_blocks: u64,
    pub free_inodes: u64,
    /// Names of the features declared on-disk (extents, 64bit, metadata_csum...).
    pub features: Vec<String>,
    /// Bits declared but unknown to this version.
    pub unknown_features: Vec<String>,
    /// true if the journal contains pending transactions (filesystem not unmounted cleanly).
    pub needs_journal_recovery: bool,
    pub warnings: Vec<String>,
}

/// Directory entry (or lookup result).
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub inode: u32,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub mode: u32,
    /// Linux marks: 1 = immutable, 2 = append-only.
    pub marks: u8,
}

impl Entry {
    pub fn type_char(&self) -> char {
        if self.is_symlink {
            'l'
        } else if self.is_dir {
            'd'
        } else {
            '-'
        }
    }

    /// Unix-style permission string (rwxrwxrwx; `s` and `t` show the special
    /// bits as `ls -l` does).
    pub fn mode_str(&self) -> String {
        crate::perm::symbolic((self.mode & 0o7777) as u16, self.is_dir)
            .chars()
            .skip(1)
            .collect()
    }

    /// The letters of the Linux marks (`i`, `a`), empty when there are none.
    pub fn marks_str(&self) -> String {
        let mut s = String::new();
        if self.marks & 1 != 0 {
            s.push('i');
        }
        if self.marks & 2 != 0 {
            s.push('a');
        }
        s
    }
}

/// Read interface to a filesystem (no writing).
pub trait FileSystem {
    fn info(&self) -> FsInfo;
    /// Resolves an absolute path ("/a/b/c") and returns the final entry.
    fn lookup(&self, path: &str) -> Result<Entry>;
    /// Lists the children of the directory at the given path.
    fn list(&self, path: &str) -> Result<Vec<Entry>>;
    /// Reads up to `buf.len()` bytes from the file starting at `offset`.
    /// Returns the amount actually read (0 = end of file).
    fn read_file(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize>;
    /// Reads the whole file, with a safety cap of `limit` bytes.
    fn read_file_all(&self, path: &str, limit: u64) -> Result<Vec<u8>>;

    /// The encrypted parts of the volume that are still locked (an encrypted
    /// dataset, volume or folder policy). Empty when nothing is locked or the
    /// format has no encryption. Locked parts read as `Unsupported`.
    fn locked(&self) -> Vec<LockedPart> {
        Vec::new()
    }

    /// Unlocks one part returned by `locked` with the secret the user typed
    /// (a passphrase or a raw key; `LockedPart::accepts` says which). A wrong
    /// secret returns `FsError::WriteRefused` and changes nothing. The secret
    /// is never logged.
    fn unlock(&mut self, part: &str, _secret: &str) -> Result<()> {
        Err(FsError::Unsupported(format!(
            "this volume has no encryption support ({part})"
        )))
    }
}

/// What kind of secret a locked part accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    /// A passphrase.
    Passphrase,
    /// A raw key written in hexadecimal.
    RawKey,
    /// Either of the two.
    Either,
}

/// An encrypted part of a volume that is locked.
#[derive(Debug, Clone)]
pub struct LockedPart {
    /// Identifier passed back to `unlock`.
    pub id: String,
    /// What the user sees in the key window: the volume, dataset or folder.
    pub label: String,
    /// The secret it accepts.
    pub accepts: SecretKind,
}

/// Splits an absolute path into components; rejects `..` (unsupported).
pub fn split_path(path: &str) -> Result<Vec<String>> {
    if path.split('/').any(|c| c == "..") {
        return Err(FsError::Unsupported(
            "paths with '..' are not supported in this version".into(),
        ));
    }
    let out: Vec<String> = path
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(|c| c.to_string())
        .collect();
    Ok(out)
}

/// Formats bytes into human-readable units (KiB/MiB/GiB).
pub fn human_bytes(n: u64) -> String {
    const K: f64 = 1024.0;
    let v = n as f64;
    if v >= K * K * K {
        format!("{:.1} GiB", v / (K * K * K))
    } else if v >= K * K {
        format!("{:.1} MiB", v / (K * K))
    } else if v >= K {
        format!("{:.1} KiB", v / K)
    } else {
        format!("{} B", n)
    }
}

/// Lower-case hexadecimal text of some bytes.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// An error of an exact read: the end of the source becomes `short()`, any
/// other error stays what it is.
pub(crate) fn eof_or(e: std::io::Error, short: impl FnOnce() -> FsError) -> FsError {
    match e.kind() {
        std::io::ErrorKind::UnexpectedEof => short(),
        _ => e.into(),
    }
}
