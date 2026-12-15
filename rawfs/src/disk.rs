//! disk — user-mode access to disks, partitions and image files (no driver).
//!
//! Everything here uses only `std`. On Windows, `FileSource` opens paths like
//! `\\.\PHYSICALDRIVE<n>` (whole disk, requires Administrator) and `\\.\D:`
//! (raw volume); on Linux, `/dev/sdX`, `/dev/nvme*` or any image file. Reads
//! and writes are positional (`pread`/`pwrite`) and stateless.
//!
//! Windows only transfers whole, sector aligned blocks to and from raw
//! devices, so on them reads go through an aligned bounce buffer and writes
//! are read-modify-write of the surrounding blocks.

#[path = "disk_gpt.rs"]
pub mod gpt;
#[path = "disk_probe.rs"]
pub mod probe;

use std::fs::File;
use std::io::{self, Seek, SeekFrom};

/// Alignment of device transfers: a multiple of 512 and of 4096 byte sectors.
const ALIGN: usize = 4096;
/// Largest single device transfer.
const MAX_CHUNK: usize = 1 << 20;
/// Size of the blocks the read cache keeps. Small reads of a device (the
/// metadata of a folder: inodes, directory blocks) land close to each other,
/// and a disk takes about as long to give 64 KiB as 4 KiB.
const CACHE_CHUNK: usize = 64 * 1024;
/// Blocks kept at most: 64 MiB.
const CACHE_SLOTS: usize = 1024;

struct Slot {
    key: u64,
    chunk: u64,
    data: std::sync::Arc<Vec<u8>>,
}

/// Blocks read from read-only devices, shared by every handle of the program
/// (a listing on its own handle finds what another one already read).
static READ_CACHE: std::sync::Mutex<Vec<Option<Slot>>> = std::sync::Mutex::new(Vec::new());

fn cache_lock() -> std::sync::MutexGuard<'static, Vec<Option<Slot>>> {
    let mut g = READ_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_empty() {
        g.resize_with(CACHE_SLOTS, || None);
    }
    g
}

/// Forgets every block read so far. Called when a volume is opened again and
/// by every write, so a read never returns what was already replaced.
pub fn clear_read_cache() {
    let mut g = READ_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    g.clear();
}

fn path_key(path: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::hash::DefaultHasher::new();
    path.trim().to_ascii_lowercase().hash(&mut h);
    h.finish()
}

fn slot_of(key: u64, chunk: u64) -> usize {
    (key ^ chunk.wrapping_mul(0x9E37_79B9_7F4A_7C15)) as usize % CACHE_SLOTS
}

/// True for paths that name a disk or volume instead of a file.
pub fn is_device_path(path: &str) -> bool {
    let p = path.trim().replace('/', "\\");
    if let Some(rest) = p.strip_prefix("\\\\.\\") {
        return !rest.is_empty();
    }
    if let Some(rest) = p.strip_prefix("\\\\?\\") {
        let r = rest.to_ascii_lowercase();
        return r.starts_with("physicaldrive")
            || r.starts_with("globalroot")
            || (r.starts_with("volume{") && r.trim_end_matches('\\').ends_with('}'))
            || (r.len() == 2 && r.ends_with(':'));
    }
    cfg!(unix) && path.starts_with("/dev/")
}

/// Reads exactly `buf.len()` bytes at `offset`; a source that ends first is
/// an `UnexpectedEof` error.
pub fn read_exact_at(src: &dyn DiskSource, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let n = src.read_at(offset + done as u64, &mut buf[done..])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        done += n;
    }
    Ok(())
}

/// Writes all of `buf` at `offset`; a source that takes nothing is a
/// "short write" error.
pub fn write_all_at(src: &dyn DiskSource, offset: u64, buf: &[u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let n = src.write_at(offset + done as u64, &buf[done..])?;
        if n == 0 {
            return Err(io::Error::other("short write"));
        }
        done += n;
    }
    Ok(())
}

/// Data source addressable by absolute offset.
pub trait DiskSource: Send {
    /// Reads up to `buf.len()` bytes at `offset`; returns the total read (0 = EOF).
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;

    /// Writes `buf` at `offset`; returns the total written.
    /// Read-only sources return a permission error.
    fn write_at(&self, _offset: u64, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "source opened read-only",
        ))
    }

    /// Pushes what was written down to the medium.
    fn flush(&self) -> io::Result<()> {
        Ok(())
    }

    /// Total source size in bytes.
    fn size(&self) -> io::Result<u64>;
}

/// Bytes written to any source since the program started (for progress).
pub static DEVICE_WRITTEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Regular file, disk image or raw device.
pub struct FileSource {
    file: File,
    len: u64,
    writable: bool,
    device: bool,
    /// Identifies the path in the read cache.
    key: u64,
    /// Small reads go through the read cache (read-only devices).
    cached: bool,
    /// The parts of a split image (`x.img.001`, `x.img.002`, ...) read as
    /// one source; empty for everything else.
    parts: Vec<crate::imaging::SplitPart>,
}

impl FileSource {
    /// Opens in read-only mode.
    pub fn open(path: &str) -> io::Result<FileSource> {
        if let Some(parts) = crate::imaging::open_split(path)? {
            return Ok(FileSource {
                file: crate::imaging::split_first(&parts)?,
                len: crate::imaging::split_len(&parts),
                writable: false,
                device: false,
                key: path_key(path),
                cached: false,
                parts,
            });
        }
        let file = File::open(path)?;
        finish(file, false, is_device_path(path), path_key(path))
    }

    /// Opens in read + write mode (required to write to the filesystem).
    /// On Windows this requires Administrator privileges for raw disks.
    pub fn open_rw(path: &str) -> io::Result<FileSource> {
        if crate::imaging::split_set(path).is_some() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "a split image is read-only",
            ));
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?;
        if is_device_path(path) {
            // Windows must not stand in the way of the writes (extended I/O,
            // and the lock of a volume on this very handle).
            crate::volume_lock::prepare_write_handle(&file, path)?;
        }
        finish(file, true, is_device_path(path), path_key(path))
    }

    /// Turns the read cache on or off for this handle (on by default for
    /// read-only devices). Only reads of up to 64 KiB use it.
    #[must_use]
    pub fn cached(mut self, on: bool) -> FileSource {
        self.cached = on && !self.writable;
        self
    }

    /// One 64 KiB block of the source, from the cache or read now.
    fn chunk(&self, chunk: u64) -> io::Result<std::sync::Arc<Vec<u8>>> {
        let slot = slot_of(self.key, chunk);
        if let Some(s) = cache_lock()[slot].as_ref() {
            if s.key == self.key && s.chunk == chunk {
                return Ok(s.data.clone());
            }
        }
        let start = chunk * CACHE_CHUNK as u64;
        let n = (CACHE_CHUNK as u64).min(self.len.saturating_sub(start)) as usize;
        let mut data = vec![0u8; n];
        let got = self.read_plain(start, &mut data)?;
        data.truncate(got);
        let data = std::sync::Arc::new(data);
        if got == n && n > 0 {
            cache_lock()[slot] = Some(Slot {
                key: self.key,
                chunk,
                data: data.clone(),
            });
        }
        Ok(data)
    }

    /// A small read served from 64 KiB blocks.
    fn read_cached(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let want = (buf.len() as u64).min(self.len.saturating_sub(offset)) as usize;
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let within = (pos % CACHE_CHUNK as u64) as usize;
            let data = self.chunk(pos / CACHE_CHUNK as u64)?;
            if within >= data.len() {
                break;
            }
            let take = (want - done).min(data.len() - within);
            buf[done..done + take].copy_from_slice(&data[within..within + take]);
            done += take;
            if data.len() < CACHE_CHUNK {
                break;
            }
        }
        Ok(done)
    }

    /// Returns whether the source accepts writes.
    pub fn writable(&self) -> bool {
        self.writable
    }

    /// The aligned transfer that covers the start of `remaining` bytes at
    /// `pos`: (where it starts, bytes to skip in it, bytes of the caller it
    /// holds, its length). The device size is a whole number of sectors, so
    /// clamping to it keeps the length valid at the very end of the disk.
    fn aligned_span(&self, pos: u64, remaining: usize) -> (u64, usize, usize, usize) {
        let skip = (pos % ALIGN as u64) as usize;
        let start = pos - skip as u64;
        let take = remaining.min(MAX_CHUNK - skip);
        let end = (start + (skip + take).next_multiple_of(ALIGN) as u64).min(self.len);
        (start, skip, take, (end - start) as usize)
    }

    /// Reads from a disk or volume: the transfer starts, ends and lands on
    /// aligned boundaries, whatever range the caller asked for.
    fn read_device(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let want = (buf.len() as u64).min(self.len.saturating_sub(offset)) as usize;
        let mut done = 0usize;
        while done < want {
            let (start, skip, take, n) = self.aligned_span(offset + done as u64, want - done);
            let (mut raw, lead) = aligned_buffer(n);
            let block = &mut raw[lead..lead + n];
            let got = read_once(&self.file, start, block)?;
            if got <= skip {
                break;
            }
            let copy = take.min(got - skip);
            buf[done..done + copy].copy_from_slice(&block[skip..skip + copy]);
            done += copy;
            if got < n {
                break;
            }
        }
        Ok(done)
    }

    /// Writes to a disk or volume: the blocks around the range are read,
    /// patched and written back whole.
    fn write_device(&self, offset: u64, buf: &[u8]) -> io::Result<usize> {
        if offset > self.len || buf.len() as u64 > self.len - offset {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write past the end of the device",
            ));
        }
        let short = || io::Error::new(io::ErrorKind::UnexpectedEof, "short device transfer");
        let mut done = 0usize;
        while done < buf.len() {
            let (start, skip, take, n) = self.aligned_span(offset + done as u64, buf.len() - done);
            let (mut raw, lead) = aligned_buffer(n);
            let block = &mut raw[lead..lead + n];
            if (skip != 0 || take != n) && read_once(&self.file, start, block)? != n {
                return Err(short());
            }
            block[skip..skip + take].copy_from_slice(&buf[done..done + take]);
            if write_once(&self.file, start, block)? != n {
                return Err(short());
            }
            done += take;
        }
        Ok(done)
    }
}

/// A zeroed buffer of `n` bytes and the offset in it where an aligned
/// stretch of that length begins.
fn aligned_buffer(n: usize) -> (Vec<u8>, usize) {
    let raw = vec![0u8; n + ALIGN - 1];
    let lead = (ALIGN - raw.as_ptr() as usize % ALIGN) % ALIGN;
    (raw, lead)
}

fn finish(file: File, writable: bool, device_path: bool, key: u64) -> io::Result<FileSource> {
    // `File::metadata` (GetFileInformationByHandle) is rejected by raw disk
    // device objects on Windows: device objects do not answer
    // IRP_MJ_QUERY_INFORMATION and the query fails with
    // ERROR_INVALID_FUNCTION ("Incorrect function", os error 1) — the same
    // wall Python hit (CPython bpo-25639). So the metadata size is only the
    // first attempt; device handles report their size through
    // IOCTL_DISK_GET_LENGTH_INFO instead, and seeking is the last resort.
    let mut len = file.metadata().map(|m| m.len()).unwrap_or(0);
    // Only devices answer the length IOCTL: it also catches a device reached
    // through a name `is_device_path` does not know.
    let ioctl_len = device_length(&file);
    let device = device_path || ioctl_len.is_some();
    if len == 0 {
        len = ioctl_len.unwrap_or(0);
    }
    if len == 0 {
        len = (&file).seek(SeekFrom::End(0))?;
        (&file).seek(SeekFrom::Start(0))?;
    }
    Ok(FileSource {
        file,
        len,
        writable,
        device,
        key,
        cached: device && !writable,
        parts: Vec::new(),
    })
}

/// Size of a whole disk or volume through `IOCTL_DISK_GET_LENGTH_INFO`,
/// which disk and volume handles always support even where metadata
/// queries fail. `None` when the handle is not a device (regular files)
/// or the request fails.
#[cfg(windows)]
#[allow(unsafe_code)] // windows-sys is raw FFI by design; each call is SAFETY-commented.
fn device_length(file: &File) -> Option<u64> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    // CTL_CODE(IOCTL_DISK_BASE = 0x00000007, 0x0000, METHOD_BUFFERED,
    // FILE_ANY_ACCESS) — stable Win32 value, defined here so the call does
    // not depend on the generated crate exporting that exact name.
    const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;

    #[repr(C)]
    struct LengthInformation {
        /// LARGE_INTEGER: size of the disk or volume, in bytes.
        length: i64,
    }

    let mut out = LengthInformation { length: 0 };
    let mut returned: u32 = 0;
    // SAFETY: `out` outlives the call and its exact size is passed;
    // `returned` receives the byte count. The handle is the open File's
    // own handle; the request only reports the length, no data moves.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle().cast::<core::ffi::c_void>(),
            IOCTL_DISK_GET_LENGTH_INFO,
            std::ptr::null(),
            0,
            (&mut out as *mut LengthInformation).cast::<core::ffi::c_void>(),
            size_of_val(&out) as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || out.length <= 0 {
        None
    } else {
        Some(out.length as u64)
    }
}

#[cfg(not(windows))]
fn device_length(_file: &File) -> Option<u64> {
    None
}

impl FileSource {
    /// A read straight from the file or device.
    fn read_plain(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.parts.is_empty() {
            return crate::imaging::read_split(&self.parts, offset, buf);
        }
        if self.device {
            return self.read_device(offset, buf);
        }
        let mut total = 0usize;
        loop {
            let n = read_once(&self.file, offset + total as u64, &mut buf[total..])?;
            total += n;
            if n == 0 || total == buf.len() {
                break;
            }
        }
        Ok(total)
    }
}

impl DiskSource for FileSource {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if self.cached && !buf.is_empty() && buf.len() <= CACHE_CHUNK {
            return self.read_cached(offset, buf);
        }
        self.read_plain(offset, buf)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<usize> {
        // Whatever other handles read before is about to be out of date.
        clear_read_cache();
        if !self.writable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "source opened read-only",
            ));
        }
        if self.device && (offset > self.len || buf.len() as u64 > self.len - offset) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write past the end of the device",
            ));
        }
        // In slices, so the progress moves inside a large transfer.
        let mut total = 0usize;
        for part in buf.chunks(1 << 20) {
            let at = offset + total as u64;
            let n = if self.device {
                self.write_device(at, part)?
            } else {
                let mut n = 0usize;
                while n < part.len() {
                    let k = write_once(&self.file, at + n as u64, &part[n..])?;
                    if k == 0 {
                        break;
                    }
                    n += k;
                }
                n
            };
            total += n;
            DEVICE_WRITTEN.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            if n < part.len() {
                break;
            }
        }
        Ok(total)
    }

    fn flush(&self) -> io::Result<()> {
        if !self.writable {
            return Ok(());
        }
        let result = self.file.sync_data();
        // Some device stacks reject the flush request; the transfers to a raw
        // device do not go through the file cache anyway.
        if self.device { Ok(()) } else { result }
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.len)
    }
}

#[cfg(unix)]
fn read_once(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

#[cfg(windows)]
fn read_once(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[cfg(unix)]
fn write_once(file: &File, offset: u64, buf: &[u8]) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.write_at(buf, offset)
}

#[cfg(windows)]
fn write_once(file: &File, offset: u64, buf: &[u8]) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_write(buf, offset)
}

#[cfg(not(any(unix, windows)))]
fn read_once(_file: &File, _offset: u64, _buf: &mut [u8]) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "platform without positional read support",
    ))
}

#[cfg(not(any(unix, windows)))]
fn write_once(_file: &File, _offset: u64, _buf: &[u8]) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "platform without positional write support",
    ))
}

/// Little-endian reads at an offset (the partition tables and probes).
pub(crate) fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

pub(crate) fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

pub(crate) fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o],
        b[o + 1],
        b[o + 2],
        b[o + 3],
        b[o + 4],
        b[o + 5],
        b[o + 6],
        b[o + 7],
    ])
}
