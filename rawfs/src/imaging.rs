//! imaging — copies a volume, a whole disk or any opened source into an image
//! file.
//!
//! * The image is written to `<name>.part` files and renamed only when the
//!   copy (and the verify pass) went through; a cancelled or failed copy
//!   leaves no file behind.
//! * A block that cannot be read is read again in smaller blocks (64 KiB,
//!   4 KiB, 512 bytes), each sector is tried three times, and a sector that
//!   still fails is stored as zeros and counted: the report always says how
//!   many sectors were lost and where the first ones are.
//! * The SHA-256 of what was imaged (lost sectors as zeros, so it is the
//!   hash of the image file) is computed during the copy; the optional
//!   verify pass reads the image back and compares its hash.
//! * Blocks that are all zeros are not written when the destination file
//!   system keeps sparse files (the file is made sparse), and are written
//!   when it does not.
//! * The image is never written to the device it is read from.
//! * With a part size, the image is cut into `<name>.001`, `<name>.002`, ...
//!   which [`open_split`] (used by `FileSource::open`) reads back as one
//!   source when the first part is opened.

use crate::app::Progress;
use crate::disk::{DiskSource, FileSource, read_exact_at};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// Size of one copy block.
const BLOCK: usize = 1 << 20;
/// Smallest unit of a read error: a sector.
const SECTOR: usize = 512;
/// The sizes a block that fails is cut into, largest first.
const LADDER: [usize; 3] = [64 * 1024, 4096, SECTOR];
/// Reads of a sector in all before it is given up.
const SECTOR_TRIES: u32 = 3;
/// Zero blocks are found, and skipped, in pieces of this size.
const HOLE: usize = 4096;
/// Bad sector offsets kept in the report.
const BAD_LIST: usize = 256;

/// Bad sectors found by the copy that runs (or ran last).
pub static BAD_SECTORS: AtomicU64 = AtomicU64::new(0);
/// Bytes of zeros not written (sparse output) by the copy that runs.
pub static SPARSE_BYTES: AtomicU64 = AtomicU64::new(0);
/// 0 while copying, 1 while the image is read back.
pub static PHASE: AtomicU8 = AtomicU8::new(0);

/// What the person chose besides the source and the destination.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImageOptions {
    /// Read the image back and compare its SHA-256 with the source's.
    pub verify: bool,
    /// Cut the image into parts of this many MiB (0: one file).
    pub split_mib: u64,
}

/// What a finished (or cancelled) copy did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageReport {
    /// Bytes of the image.
    pub bytes: u64,
    /// The files written, in order.
    pub files: Vec<String>,
    /// Sectors (512 bytes) that could not be read and were stored as zeros.
    pub bad_sectors: u64,
    /// Offsets (from the start of the range) of the first bad areas.
    pub bad_offsets: Vec<u64>,
    /// Bytes of zeros that were not written.
    pub sparse_bytes: u64,
    /// Whether the image files are sparse.
    pub sparse: bool,
    /// SHA-256 of the image, in lower case hex.
    pub sha256: String,
    /// The verify pass: `None` when not asked for.
    pub verified: Option<bool>,
    /// Stopped by the user; nothing was kept.
    pub cancelled: bool,
}

/// Why an image was not made.
#[derive(Debug)]
pub enum ImageError {
    /// Nothing to copy.
    Empty,
    /// The range is not inside the source.
    BadRange(String),
    /// The destination is the source file.
    SameFile,
    /// The destination is on the disk the range is read from.
    SameDevice,
    /// The source could not be opened.
    Source(io::Error),
    /// The destination could not be made or written: (what, error).
    Dest(String, io::Error),
    /// The image read back is not what was read from the source.
    VerifyFailed {
        /// SHA-256 of the source data.
        expected: String,
        /// SHA-256 of the image read back.
        found: String,
    },
}

impl std::fmt::Display for ImageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImageError::Empty => write!(f, "there is nothing to copy"),
            ImageError::BadRange(s) => write!(f, "the range is outside the source: {s}"),
            ImageError::SameFile => write!(f, "the image cannot be written over its own source"),
            ImageError::SameDevice => {
                write!(f, "the image cannot be written to the device it is read from")
            }
            ImageError::Source(e) => write!(f, "cannot read the source: {e}"),
            ImageError::Dest(what, e) => write!(f, "cannot write the image ({what}): {e}"),
            ImageError::VerifyFailed { expected, found } => {
                write!(f, "the image does not match the source (expected {expected}, found {found})")
            }
        }
    }
}

impl std::error::Error for ImageError {}

// ---- split images ------------------------------------------------------------

/// One file of a split image.
#[derive(Debug)]
pub struct SplitPart {
    file: File,
    start: u64,
    len: u64,
}

/// `<base>.NNN` for part `index` (1-based).
pub fn split_name(base: &str, index: usize) -> String {
    format!("{base}.{index:03}")
}

/// The files of the split image whose first part is `path` (`x.img.001`):
/// `Some` only when a second part exists too.
pub fn split_set(path: &str) -> Option<Vec<PathBuf>> {
    let p = path.trim();
    let lower = p.to_ascii_lowercase();
    if !lower.ends_with(".001") {
        return None;
    }
    let base = &p[..p.len() - 4];
    let mut out = Vec::new();
    let mut i = 1usize;
    loop {
        let next = PathBuf::from(split_name(base, i));
        if !next.is_file() {
            break;
        }
        out.push(next);
        i += 1;
        if i > 99_999 {
            break;
        }
    }
    (out.len() >= 2).then_some(out)
}

/// Opens every part of the split image whose first part is `path`; `None`
/// when `path` is not the first part of a split image.
pub fn open_split(path: &str) -> io::Result<Option<Vec<SplitPart>>> {
    let Some(files) = split_set(path) else {
        return Ok(None);
    };
    let mut parts = Vec::with_capacity(files.len());
    let mut start = 0u64;
    for f in files {
        let file = File::open(&f)?;
        let len = file.metadata()?.len();
        parts.push(SplitPart { file, start, len });
        start = start.saturating_add(len);
    }
    Ok(Some(parts))
}

/// Total size of the parts.
pub fn split_len(parts: &[SplitPart]) -> u64 {
    parts.last().map_or(0, |p| p.start.saturating_add(p.len))
}

/// A first handle on the first part (the stand-in for the one file a
/// `FileSource` has).
pub fn split_first(parts: &[SplitPart]) -> io::Result<File> {
    match parts.first() {
        Some(p) => p.file.try_clone(),
        None => Err(io::Error::new(io::ErrorKind::NotFound, "no parts")),
    }
}

/// Reads at an offset of the whole image; a read never crosses into the
/// next part inside one call, the caller's loop continues there.
pub fn read_split(parts: &[SplitPart], offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mut done = 0usize;
    while done < buf.len() {
        let at = offset + done as u64;
        let Some(part) = parts.iter().find(|p| at >= p.start && at - p.start < p.len) else {
            break;
        };
        let inside = at - part.start;
        let want = ((part.len - inside).min((buf.len() - done) as u64)) as usize;
        let n = pread(&part.file, inside, &mut buf[done..done + want])?;
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

#[cfg(unix)]
fn pread(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

#[cfg(windows)]
fn pread(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[cfg(not(any(unix, windows)))]
fn pread(_file: &File, _offset: u64, _buf: &mut [u8]) -> io::Result<usize> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "no positional read"))
}

// ---- destination checks --------------------------------------------------------

/// Resolves a path that may not exist yet: its folder is resolved and the
/// file name put back.
fn resolve(path: &Path) -> PathBuf {
    if let Ok(p) = std::fs::canonicalize(path) {
        return p;
    }
    let name = path.file_name().map(|n| n.to_os_string());
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    match (std::fs::canonicalize(dir), name) {
        (Ok(d), Some(n)) => d.join(n),
        _ => path.to_path_buf(),
    }
}

/// Refuses a destination that is the source file, or lives on the device
/// the range `[base, base + len)` of `source` is read from.
pub fn check_destination(source: &str, base: u64, len: u64, dest: &str) -> Result<(), ImageError> {
    let dest_path = resolve(Path::new(dest.trim()));
    let is_device = crate::disk::is_device_path(source);
    if !is_device {
        let src_path = resolve(Path::new(source.trim()));
        let mut names = vec![dest_path.clone()];
        for i in 1..=3 {
            names.push(PathBuf::from(split_name(&dest_path.to_string_lossy(), i)));
        }
        let hit = |a: &Path, b: &Path| {
            let (a, b) = (a.to_string_lossy(), b.to_string_lossy());
            if cfg!(windows) { a.eq_ignore_ascii_case(&b) } else { a == b }
        };
        if names.iter().any(|n| hit(n, &src_path)) {
            return Err(ImageError::SameFile);
        }
        // A split source: any of its parts.
        if let Some(set) = split_set(source) {
            for part in set {
                let part = resolve(&part);
                if names.iter().any(|n| hit(n, &part)) {
                    return Err(ImageError::SameFile);
                }
            }
        }
        return Ok(());
    }
    if let (Some(from), Some(to)) = (
        crate::volume_lock::source_extents(source, base, len),
        crate::volume_lock::host_extents(&dest_path.to_string_lossy()),
    ) && from.iter().any(|a| to.iter().any(|b| a.overlaps(b.disk, b.start, b.len)))
    {
        return Err(ImageError::SameDevice);
    }
    if same_block_device(source, &dest_path) {
        return Err(ImageError::SameDevice);
    }
    Ok(())
}

/// Unix: the destination folder is a file system of the source device.
#[cfg(unix)]
fn same_block_device(source: &str, dest: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(src) = std::fs::metadata(source) else {
        return false;
    };
    let dir = dest.parent().unwrap_or(Path::new("/"));
    std::fs::metadata(dir).is_ok_and(|d| src.rdev() != 0 && d.dev() == src.rdev())
}

#[cfg(not(unix))]
fn same_block_device(_source: &str, _dest: &Path) -> bool {
    false
}

// ---- sparse files --------------------------------------------------------------

/// Marks `file` sparse; false when the file system does not keep sparse files.
#[cfg(windows)]
#[allow(unsafe_code)] // windows-sys is raw FFI by design; each call is SAFETY-commented.
fn make_sparse(file: &File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
    let mut returned = 0u32;
    // SAFETY: the handle is the open file's own; the request has no buffers.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle().cast::<core::ffi::c_void>(),
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    ok != 0
}

#[cfg(not(windows))]
fn make_sparse(_file: &File) -> bool {
    true
}

/// Whether the file system of `dir` keeps sparse files
/// (`FILE_SUPPORTS_SPARSE_FILES`).
#[cfg(windows)]
#[allow(unsafe_code)] // windows-sys is raw FFI by design; each call is SAFETY-commented.
fn supports_sparse(dir: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};
    let full = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let wide: Vec<u16> = full.to_string_lossy().encode_utf16().chain([0]).collect();
    let mut root = [0u16; 261];
    // SAFETY: both buffers outlive the call and the size is passed.
    if unsafe { GetVolumePathNameW(wide.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
        return false;
    }
    let mut flags = 0u32;
    // SAFETY: `root` is NUL-terminated; the unused outputs are NULL.
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut flags,
            std::ptr::null_mut(),
            0,
        )
    };
    ok != 0 && flags & 0x40 /* FILE_SUPPORTS_SPARSE_FILES */ != 0
}

#[cfg(not(windows))]
fn supports_sparse(_dir: &Path) -> bool {
    true
}

// ---- the copy -------------------------------------------------------------------

/// The size of the range from `base` to the end of `path`.
pub fn range_len(path: &str, base: u64) -> io::Result<u64> {
    let src = FileSource::open(path)?;
    Ok(src.size()?.saturating_sub(base))
}

/// Copies the range `[base, base + len)` of the source `path` into `dest`
/// (see the module text). `len == 0` means everything after `base`. The
/// progress counts bytes: the copy, then the verify pass when asked for.
pub fn create_image(
    path: &str,
    base: u64,
    len: u64,
    dest: &str,
    opts: &ImageOptions,
    p: &Progress,
) -> Result<ImageReport, ImageError> {
    let src = FileSource::open(path).map_err(ImageError::Source)?;
    let size = src.size().map_err(ImageError::Source)?;
    let len = if len == 0 { size.saturating_sub(base) } else { len };
    check_destination(path, base, len, dest)?;
    copy_range(&src, base, len, dest, opts, p)
}

/// The names of the part files for `dest`: (final, temporary) pairs.
fn part_names(dest: &str, parts: usize, split: bool) -> Vec<(String, String)> {
    (1..=parts)
        .map(|i| {
            let fin = if split { split_name(dest, i) } else { dest.to_string() };
            let tmp = format!("{fin}.part");
            (fin, tmp)
        })
        .collect()
}

/// Deletes the temporary files unless `keep` is set (also on a panic).
struct Leftovers {
    paths: Vec<String>,
    keep: bool,
}

impl Drop for Leftovers {
    fn drop(&mut self) {
        if !self.keep {
            for p in &self.paths {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

/// Collects the bad sectors of one copy.
struct Bad {
    origin: u64,
    sectors: u64,
    offsets: Vec<u64>,
}

impl Bad {
    fn lose(&mut self, pos: u64, bytes: usize) {
        let n = bytes.div_ceil(SECTOR) as u64;
        self.sectors += n;
        BAD_SECTORS.fetch_add(n, Ordering::Relaxed);
        if self.offsets.len() < BAD_LIST {
            self.offsets.push(pos - self.origin);
        }
    }
}

/// The largest size of the ladder below `n`.
fn next_smaller(n: usize) -> Option<usize> {
    LADDER.iter().copied().find(|&s| s < n)
}

/// Fills `buf` from `pos`; what cannot be read, in the smallest blocks and
/// after retries, becomes zeros and is counted.
fn fill(src: &dyn DiskSource, pos: u64, buf: &mut [u8], bad: &mut Bad, p: &Progress) {
    if read_exact_at(src, pos, buf).is_ok() {
        return;
    }
    match next_smaller(buf.len()) {
        Some(step) => {
            for (i, chunk) in buf.chunks_mut(step).enumerate() {
                if p.cancelled() {
                    chunk.fill(0);
                    continue;
                }
                fill(src, pos + (i * step) as u64, chunk, bad, p);
            }
        }
        None => {
            for _ in 1..SECTOR_TRIES {
                if read_exact_at(src, pos, buf).is_ok() {
                    return;
                }
            }
            buf.fill(0);
            bad.lose(pos, buf.len());
        }
    }
}

/// Writes `data` at the current position of `file`; the pieces that are all
/// zeros are skipped (the file is sparse) when `sparse`. Returns the bytes
/// skipped.
fn put(file: &mut File, data: &[u8], sparse: bool) -> io::Result<u64> {
    if !sparse {
        file.write_all(data)?;
        return Ok(0);
    }
    let mut skipped = 0u64;
    let mut run_start = 0usize;
    let mut at = 0usize;
    while at < data.len() {
        let end = (at + HOLE).min(data.len());
        if data[at..end].iter().all(|&b| b == 0) {
            if run_start < at {
                file.write_all(&data[run_start..at])?;
            }
            file.seek(SeekFrom::Current((end - at) as i64))?;
            skipped += (end - at) as u64;
            run_start = end;
        }
        at = end;
    }
    if run_start < data.len() {
        file.write_all(&data[run_start..])?;
    }
    Ok(skipped)
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Removes the parts of an older split image of the same name, so that the
/// new image is not followed by stale parts.
fn remove_stale_parts(dest: &str) {
    let mut i = 1usize;
    while Path::new(&split_name(dest, i)).is_file() {
        let _ = std::fs::remove_file(split_name(dest, i));
        i += 1;
    }
}

/// [`create_image`] on a source that is already open (no device checks).
pub fn copy_range(
    src: &dyn DiskSource,
    base: u64,
    len: u64,
    dest: &str,
    opts: &ImageOptions,
    p: &Progress,
) -> Result<ImageReport, ImageError> {
    use std::sync::atomic::Ordering::Relaxed;
    let size = src.size().map_err(ImageError::Source)?;
    if len == 0 {
        return Err(ImageError::Empty);
    }
    if base.checked_add(len).is_none_or(|end| end > size) {
        return Err(ImageError::BadRange(format!("{base}+{len} > {size}")));
    }
    let dest = dest.trim();
    let dest_dir = Path::new(dest).parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let fail = |what: &str, e: io::Error| ImageError::Dest(what.to_string(), e);

    let split = opts.split_mib > 0;
    let part_size = if split { opts.split_mib.saturating_mul(1 << 20) } else { len };
    let parts = len.div_ceil(part_size).max(1) as usize;
    let names = part_names(dest, parts, split);
    let mut guard = Leftovers { paths: names.iter().map(|n| n.1.clone()).collect(), keep: false };

    BAD_SECTORS.store(0, Relaxed);
    SPARSE_BYTES.store(0, Relaxed);
    PHASE.store(0, Relaxed);
    let passes = if opts.verify { 2 } else { 1 };
    p.total.store(len.saturating_mul(passes), Relaxed);
    p.set_current(dest);

    let sparse_fs = supports_sparse(dest_dir);
    let mut sparse_used = false;
    let mut bad = Bad { origin: base, sectors: 0, offsets: Vec::new() };
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BLOCK];
    let mut skipped_total = 0u64;
    let mut offset = 0u64;
    for (index, (_, tmp)) in names.iter().enumerate() {
        let part_len = (len - index as u64 * part_size).min(part_size);
        let mut file = File::create(tmp).map_err(|e| fail(tmp, e))?;
        let sparse = sparse_fs && make_sparse(&file);
        sparse_used |= sparse;
        let mut in_part = 0u64;
        while in_part < part_len {
            if p.cancelled() {
                return Ok(ImageReport { cancelled: true, ..ImageReport::default() });
            }
            let n = (part_len - in_part).min(BLOCK as u64) as usize;
            let block = &mut buf[..n];
            fill(src, base + offset, block, &mut bad, p);
            if p.cancelled() {
                return Ok(ImageReport { cancelled: true, ..ImageReport::default() });
            }
            hasher.update(&*block);
            let skipped = put(&mut file, block, sparse).map_err(|e| fail(tmp, e))?;
            skipped_total += skipped;
            SPARSE_BYTES.store(skipped_total, Relaxed);
            offset += n as u64;
            in_part += n as u64;
            p.done.fetch_add(n as u64, Relaxed);
        }
        // The last zeros of a sparse part were only skipped: the length makes them.
        file.set_len(part_len).map_err(|e| fail(tmp, e))?;
        file.sync_all().map_err(|e| fail(tmp, e))?;
    }
    let sum = hex(&hasher.finalize());

    let mut verified = None;
    if opts.verify {
        PHASE.store(1, Relaxed);
        let tmps: Vec<&str> = names.iter().map(|n| n.1.as_str()).collect();
        match read_back(&tmps, len, p).map_err(|e| fail("verify", e))? {
            None => return Ok(ImageReport { cancelled: true, ..ImageReport::default() }),
            Some(found) if found != sum => {
                return Err(ImageError::VerifyFailed { expected: sum, found });
            }
            Some(_) => verified = Some(true),
        }
    }

    // Everything is on disk: the parts get their names.
    if split {
        remove_stale_parts(dest);
    }
    for (done, (fin, tmp)) in names.iter().enumerate() {
        if let Err(e) = std::fs::rename(tmp, fin) {
            // No half image: the parts already named go too.
            for (gone, _) in names.iter().take(done) {
                let _ = std::fs::remove_file(gone);
            }
            return Err(fail(fin, e));
        }
    }
    guard.keep = true;
    Ok(ImageReport {
        bytes: len,
        files: names.into_iter().map(|n| n.0).collect(),
        bad_sectors: bad.sectors,
        bad_offsets: bad.offsets,
        sparse_bytes: skipped_total,
        sparse: sparse_used,
        sha256: sum,
        verified,
        cancelled: false,
    })
}

/// SHA-256 of the files read one after the other, which must hold `len`
/// bytes; `None` when the user stopped.
fn read_back(files: &[&str], len: u64, p: &Progress) -> io::Result<Option<String>> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BLOCK];
    let mut total = 0u64;
    for f in files {
        let mut file = File::open(f)?;
        loop {
            if p.cancelled() {
                return Ok(None);
            }
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total += n as u64;
            p.done.fetch_add(n as u64, Ordering::Relaxed);
        }
    }
    if total != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("the image holds {total} bytes, {len} were expected"),
        ));
    }
    Ok(Some(hex(&hasher.finalize())))
}

/// Starts a file name for an image of a source: `<stem>.img`.
pub fn default_image_name(stem: &str) -> String {
    let clean: String = stem
        .chars()
        .map(|c| if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' })
        .collect();
    let clean = clean.trim_matches('_');
    format!("{}.img", if clean.is_empty() { "disk" } else { clean })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A source in memory whose sectors in `bad` cannot be read.
    struct Mem {
        data: Vec<u8>,
        bad: Vec<(u64, u64)>,
    }

    impl DiskSource for Mem {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            let end = offset + buf.len() as u64;
            if self.bad.iter().any(|&(a, b)| offset < b && a < end) {
                return Err(io::Error::other("bad sector"));
            }
            let off = offset as usize;
            if off >= self.data.len() {
                return Ok(0);
            }
            let n = buf.len().min(self.data.len() - off);
            buf[..n].copy_from_slice(&self.data[off..off + n]);
            Ok(n)
        }

        fn size(&self) -> io::Result<u64> {
            Ok(self.data.len() as u64)
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rawfs-imaging-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| ((i * 31 + i / 7) % 251) as u8 | 1).collect()
    }

    #[test]
    fn plain_copy_with_verify_and_known_hash() {
        let dir = temp_dir("plain");
        let mut data = pattern(3 * BLOCK + 1234);
        // A hole of zeros in the middle: skipped, still part of the image.
        data[BLOCK..BLOCK + 3 * HOLE].fill(0);
        let src = Mem { data: data.clone(), bad: Vec::new() };
        let dest = dir.join("a.img");
        let opts = ImageOptions { verify: true, split_mib: 0 };
        let r = copy_range(&src, 0, data.len() as u64, &dest.to_string_lossy(), &opts, &Progress::default())
            .expect("copy");
        assert_eq!(r.bytes, data.len() as u64);
        assert_eq!(r.bad_sectors, 0);
        assert_eq!(r.verified, Some(true));
        assert_eq!(std::fs::read(&dest).expect("image"), data);
        assert_eq!(r.sha256, hex(&Sha256::digest(&data)));
        assert!(!dir.join("a.img.part").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_sectors_are_zeroed_and_counted() {
        let dir = temp_dir("bad");
        let data = pattern(2 * BLOCK);
        let bad_at = BLOCK as u64 + 3 * SECTOR as u64;
        let src = Mem { data: data.clone(), bad: vec![(bad_at, bad_at + SECTOR as u64)] };
        let dest = dir.join("b.img");
        let r = copy_range(&src, 0, data.len() as u64, &dest.to_string_lossy(), &ImageOptions::default(), &Progress::default())
            .expect("copy");
        assert_eq!(r.bad_sectors, 1);
        assert_eq!(r.bad_offsets, vec![bad_at]);
        let out = std::fs::read(&dest).expect("image");
        let mut want = data;
        want[bad_at as usize..bad_at as usize + SECTOR].fill(0);
        assert_eq!(out, want);
        assert_eq!(r.sha256, hex(&Sha256::digest(&want)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_parts_read_back_as_one_source() {
        let dir = temp_dir("split");
        let data = pattern(5 * (1 << 20) / 2);
        let src = Mem { data: data.clone(), bad: Vec::new() };
        let dest = dir.join("s.img");
        let opts = ImageOptions { verify: true, split_mib: 1 };
        let r = copy_range(&src, 0, data.len() as u64, &dest.to_string_lossy(), &opts, &Progress::default())
            .expect("copy");
        assert_eq!(r.files.len(), 3);
        assert!(r.files[0].ends_with("s.img.001"));
        let first = dir.join("s.img.001");
        let read = FileSource::open(&first.to_string_lossy()).expect("open parts");
        assert_eq!(read.size().expect("size"), data.len() as u64);
        let mut got = vec![0u8; data.len()];
        read_exact_at(&read, 0, &mut got).expect("read");
        assert_eq!(got, data);
        // A read across the boundary of two parts.
        let mut mid = vec![0u8; 4096];
        read_exact_at(&read, (1 << 20) - 2048, &mut mid).expect("read across");
        assert_eq!(mid, data[(1 << 20) - 2048..(1 << 20) + 2048]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_cancelled_copy_leaves_nothing() {
        let dir = temp_dir("cancel");
        let src = Mem { data: pattern(2 * BLOCK), bad: Vec::new() };
        let dest = dir.join("c.img");
        let p = Progress::default();
        p.cancel.store(true, Ordering::Relaxed);
        let r = copy_range(&src, 0, 2 * BLOCK as u64, &dest.to_string_lossy(), &ImageOptions::default(), &p)
            .expect("cancel is not an error");
        assert!(r.cancelled);
        assert_eq!(std::fs::read_dir(&dir).expect("dir").count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_image_never_goes_over_its_source() {
        let dir = temp_dir("same");
        let f = dir.join("src.img");
        std::fs::write(&f, [1u8; 1024]).expect("write");
        let name = f.to_string_lossy().into_owned();
        assert!(matches!(check_destination(&name, 0, 1024, &name), Err(ImageError::SameFile)));
        assert!(check_destination(&name, 0, 1024, &dir.join("other.img").to_string_lossy()).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ranges_are_checked() {
        let src = Mem { data: vec![1; 1024], bad: Vec::new() };
        let p = Progress::default();
        let o = ImageOptions::default();
        assert!(matches!(copy_range(&src, 0, 0, "x.img", &o, &p), Err(ImageError::Empty)));
        assert!(matches!(copy_range(&src, 512, 1024, "x.img", &o, &p), Err(ImageError::BadRange(_))));
    }

    #[test]
    fn names_of_images() {
        assert_eq!(default_image_name("PhysicalDrive0"), "PhysicalDrive0.img");
        assert_eq!(default_image_name("D: (Data)"), "D___Data.img");
        assert_eq!(default_image_name("///"), "disk.img");
        assert_eq!(split_name("a.img", 7), "a.img.007");
        assert_eq!(split_name("a.img", 1000), "a.img.1000");
    }
}
