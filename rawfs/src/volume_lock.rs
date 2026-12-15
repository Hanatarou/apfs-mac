//! volume_lock — keeps Windows away from a disk while it is open for writing,
//! and says who else is using a disk or an image.
//!
//! Writing to a partition or a disk while Windows has volumes mounted on it
//! is refused by the system (or, worse, races with the file system driver
//! that still caches the old blocks). Before write mode is enabled on a
//! physical disk or partition, every Windows volume whose disk extents
//! overlap the target range is locked (`FSCTL_LOCK_VOLUME`) and dismounted
//! (`FSCTL_DISMOUNT_VOLUME`), and the handles are held until write mode is
//! switched off or the volume is closed ([`release_all`]). A volume that is
//! itself the target (`\\.\D:`) is locked on the very handle that writes
//! ([`prepare_write_handle`]), because Windows refuses new opens of a locked
//! volume. The write handles also ask for `FSCTL_ALLOW_EXTENDED_DASD_IO`, so
//! the last sectors of the volume can be reached.
//!
//! [`in_use`] reports, for the write-mode confirmation and the volume
//! information window, what else holds the disk or image: volumes mounted by
//! Windows, another process, a hypervisor (a virtual machine disk file
//! locked by it, or a physical disk attached to a virtual machine).
//!
//! User mode only. The Windows calls are in the scoped-unsafe module `win`;
//! on other platforms every function is a no-op, so the crate still builds.

use std::fs::File;
use std::io;
use std::sync::Mutex;

/// A piece of a physical disk that a volume occupies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    /// Number of the physical disk (`\\.\PHYSICALDRIVE<n>`).
    pub disk: u32,
    /// First byte on the disk.
    pub start: u64,
    /// Length in bytes.
    pub len: u64,
}

impl Extent {
    /// Whether this extent shares a byte with `[start, start + len)` of `disk`.
    pub fn overlaps(&self, disk: u32, start: u64, len: u64) -> bool {
        self.disk == disk
            && self.start < start.saturating_add(len)
            && start < self.start.saturating_add(self.len)
    }
}

/// Why a volume could not be locked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockFail {
    /// The volume could not be opened for locking: access denied (the
    /// program is not running as Administrator).
    Access(String),
    /// Windows refused the lock: files of the volume are open (a program
    /// uses it, or it holds the page file).
    Busy(String),
    /// Opening or dismounting failed for another reason: (volume, system text).
    Other(String, String),
}

impl LockFail {
    /// The volume the failure is about.
    pub fn volume(&self) -> &str {
        match self {
            LockFail::Access(v) | LockFail::Busy(v) | LockFail::Other(v, _) => v,
        }
    }

    /// The failure as an I/O error (English text), for code that has no
    /// translated channel.
    pub fn into_io(self) -> io::Error {
        let kind = match self {
            LockFail::Access(_) => io::ErrorKind::PermissionDenied,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, self.to_string())
    }
}

impl std::fmt::Display for LockFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LockFail::Access(v) => write!(f, "access denied locking volume {v}"),
            LockFail::Busy(v) => write!(f, "volume {v} is in use and cannot be locked"),
            LockFail::Other(v, e) => write!(f, "volume {v} cannot be locked and dismounted: {e}"),
        }
    }
}

/// What else uses a disk, a volume or an image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UseKind {
    /// Windows has volumes of it mounted, under these names (`D:`, `E:\mnt\`).
    Mounted(Vec<String>),
    /// Another process has it open (its name, when known).
    Process(Vec<String>),
    /// A virtual machine disk file locked by the hypervisor (process names).
    VmFile(Vec<String>),
    /// A physical disk or volume attached to a virtual machine: the
    /// hypervisor processes that run.
    VmDisk(Vec<String>),
}

/// The number of `\\.\PHYSICALDRIVE<n>` (or `\\?\PHYSICALDRIVE<n>`).
pub fn physical_drive_number(path: &str) -> Option<u32> {
    let p = path.trim().replace('/', "\\").to_ascii_lowercase();
    let rest = p
        .strip_prefix("\\\\.\\physicaldrive")
        .or_else(|| p.strip_prefix("\\\\?\\physicaldrive"))?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

/// True for a Windows volume device: `\\.\D:` or `\\?\Volume{...}`.
pub fn is_volume_path(path: &str) -> bool {
    let p = path.trim().replace('/', "\\").to_ascii_lowercase();
    let Some(rest) = p.strip_prefix("\\\\.\\").or_else(|| p.strip_prefix("\\\\?\\")) else {
        return false;
    };
    let rest = rest.trim_end_matches('\\');
    let b = rest.as_bytes();
    (b.len() == 2 && b[0].is_ascii_lowercase() && b[1] == b':')
        || (rest.starts_with("volume{") && rest.ends_with('}'))
}

/// Reads the extents out of a `VOLUME_DISK_EXTENTS` answer of `returned`
/// bytes: a count, 4 bytes of padding, then 24-byte extents (disk number,
/// padding, starting offset, length).
pub fn parse_extents(buf: &[u8], returned: usize) -> Vec<Extent> {
    let end = returned.min(buf.len());
    if end < 8 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut out = Vec::new();
    for k in 0..count.min(64) {
        let at = 8 + k * 24;
        if at + 24 > end {
            break;
        }
        let u64_at = |o: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[o..o + 8]);
            u64::from_le_bytes(b)
        };
        out.push(Extent {
            disk: u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]),
            start: u64_at(at + 8),
            len: u64_at(at + 16),
        });
    }
    out
}

/// Whether a process is a hypervisor (it can hold a virtual disk).
pub fn is_hypervisor(process: &str) -> bool {
    let p = process.trim().to_ascii_lowercase();
    const KNOWN: [&str; 14] = [
        "vmware-vmx.exe",
        "vmware-vmx-debug.exe",
        "vmware-vmx-stats.exe",
        "vmplayer.exe",
        "vmware.exe",
        "virtualboxvm.exe",
        "vboxheadless.exe",
        "vboxsvc.exe",
        "vmwp.exe",
        "vmms.exe",
        "vmcompute.exe",
        "prl_vm_app.exe",
        "bhyve.exe",
        "vmmem.exe",
    ];
    KNOWN.contains(&p.as_str()) || p.starts_with("qemu-system")
}

/// Sorts the names of the processes that hold a file or device into the
/// hypervisors and the others.
pub fn classify_holders(names: &[String], file: bool) -> Vec<UseKind> {
    let mut vm: Vec<String> = Vec::new();
    let mut other: Vec<String> = Vec::new();
    for n in names {
        let list = if is_hypervisor(n) { &mut vm } else { &mut other };
        if !list.contains(n) {
            list.push(n.clone());
        }
    }
    let mut out = Vec::new();
    if !vm.is_empty() {
        out.push(if file { UseKind::VmFile(vm) } else { UseKind::VmDisk(vm) });
    }
    if !other.is_empty() || out.is_empty() {
        out.push(UseKind::Process(other));
    }
    out
}

/// What was locked for the open volume: (raw handle, name on screen).
static HELD: Mutex<Vec<(usize, String)>> = Mutex::new(Vec::new());
/// The (path, base) pairs `acquire` already took care of.
static COVERED: Mutex<Vec<(String, u64)>> = Mutex::new(Vec::new());

fn held() -> std::sync::MutexGuard<'static, Vec<(usize, String)>> {
    HELD.lock().unwrap_or_else(|e| e.into_inner())
}

fn covered() -> std::sync::MutexGuard<'static, Vec<(String, u64)>> {
    COVERED.lock().unwrap_or_else(|e| e.into_inner())
}

/// Number of Windows volumes held locked right now.
pub fn held_count() -> usize {
    held().len()
}

/// Names (drive letters or volume names) of the volumes held locked.
pub fn held_names() -> Vec<String> {
    held().iter().map(|h| h.1.clone()).collect()
}

/// Unlocks and lets go of every volume locked by [`acquire`]. Call when
/// write mode is switched off and when the volume is closed.
pub fn release_all() {
    covered().clear();
    let all: Vec<(usize, String)> = std::mem::take(&mut *held());
    for (raw, _) in all {
        win::release(raw);
    }
}

/// Makes ready the writing of the range `[base, base + len)` of `path`: the
/// Windows volumes on that range of a physical disk are locked and dismounted
/// and held until [`release_all`]. A path that is not a physical disk (an
/// image file, a volume device) needs nothing here. Returns how many
/// volumes were taken. `len == 0` means everything after `base`.
///
/// For a volume device (`\\.\D:`) the lock is only tried and given back: the
/// handle that writes takes the lock itself ([`prepare_write_handle`]), so
/// that a refusal is known before the volume is opened.
pub fn acquire(path: &str, base: u64, len: u64) -> Result<usize, LockFail> {
    if !crate::disk::is_device_path(path) {
        return Ok(0);
    }
    let key = (path.trim().to_ascii_lowercase(), base);
    if covered().contains(&key) {
        return Ok(0);
    }
    let taken = win::acquire(path, base, if len == 0 { u64::MAX / 2 } else { len })?;
    covered().push(key);
    Ok(taken)
}

/// `acquire` for a device of a volume that spans several, whose partition
/// starts at `base`: the length is the partition's when a partition table
/// says so, else the rest of the disk.
pub fn acquire_member(path: &str, base: u64) -> Result<usize, LockFail> {
    if !crate::disk::is_device_path(path) || physical_drive_number(path).is_none() {
        return acquire(path, base, 0);
    }
    if covered().contains(&(path.trim().to_ascii_lowercase(), base)) {
        return Ok(0);
    }
    acquire(path, base, partition_len(path, base))
}

/// Length of the partition of `path` that starts at `base`, from the
/// partition table of the disk; 0 (the rest of the disk) when there is none.
pub fn partition_len(path: &str, base: u64) -> u64 {
    match crate::disk::FileSource::open(path) {
        Ok(src) => crate::disk::gpt::scan_partitions(&src)
            .iter()
            .find(|p| p.start_offset == base)
            .map_or(0, |p| p.size_bytes),
        Err(_) => 0,
    }
}

/// Called by `FileSource::open_rw` on a raw device just opened for writing:
/// asks Windows to let the handle reach the whole device
/// (`FSCTL_ALLOW_EXTENDED_DASD_IO`) and, for a volume device, locks and
/// dismounts the volume on this very handle (it stays locked as long as the
/// handle lives).
pub fn prepare_write_handle(file: &File, path: &str) -> io::Result<()> {
    win::prepare_write_handle(file, path)
}

/// What else uses `path` (range `[base, base + len)` of it): volumes mounted
/// by Windows, another process, a virtual machine. Empty when nothing is
/// known to. Never opens anything for reading or writing data.
pub fn in_use(path: &str, base: u64, len: u64) -> Vec<UseKind> {
    win::in_use(path, base, if len == 0 { u64::MAX / 2 } else { len })
}

/// The disk extents that hold `path` (a file or folder of the host): `None`
/// when the file system does not live on a local disk the program can name
/// (network shares, other platforms).
pub fn host_extents(path: &str) -> Option<Vec<Extent>> {
    win::host_extents(path)
}

/// The extents of the range `[base, base + len)` of the source `path`:
/// the disk itself for a physical disk, the volume's extents (moved by
/// `base`) for a volume device; `None` when unknown.
pub fn source_extents(path: &str, base: u64, len: u64) -> Option<Vec<Extent>> {
    if let Some(n) = physical_drive_number(path) {
        return Some(vec![Extent { disk: n, start: base, len: if len == 0 { u64::MAX / 2 } else { len } }]);
    }
    if is_volume_path(path) {
        let own = win::volume_extents(path)?;
        return Some(
            own.into_iter()
                .map(|e| Extent {
                    disk: e.disk,
                    start: e.start.saturating_add(base),
                    len: if len == 0 { e.len.saturating_sub(base) } else { len.min(e.len.saturating_sub(base)) },
                })
                .collect(),
        );
    }
    None
}

#[cfg(windows)]
#[allow(unsafe_code)] // windows-sys is raw FFI by design; each call is SAFETY-commented.
mod win {
    use super::{
        Extent, LockFail, UseKind, classify_holders, held, is_volume_path,
        parse_extents, physical_drive_number,
    };
    use std::fs::File;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetVolumePathNameW,
        GetVolumePathNamesForVolumeNameW, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    /// The most the program waits for Windows to let go of a volume:
    /// attempts, and the pause between them.
    const LOCK_TRIES: u32 = 12;
    const LOCK_PAUSE_MS: u64 = 250;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const SHARE_ALL: u32 = 0x7; // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    const SHARE_RW: u32 = 0x3;
    const FSCTL_LOCK_VOLUME: u32 = 0x0009_0018;
    const FSCTL_UNLOCK_VOLUME: u32 = 0x0009_001C;
    const FSCTL_DISMOUNT_VOLUME: u32 = 0x0009_0020;
    const FSCTL_ALLOW_EXTENDED_DASD_IO: u32 = 0x0009_0083;
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_MORE_DATA: u32 = 234;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn text(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    /// A handle that closes itself.
    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the handle came from CreateFileW and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn open(path: &str, access: u32, share: u32) -> io::Result<Owned> {
        let w = wide(path);
        // SAFETY: `w` is a NUL-terminated UTF-16 buffer that outlives the call.
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                access,
                share,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(Owned(h))
        }
    }

    /// One control request without input; `out` receives the answer.
    fn control(h: HANDLE, code: u32, out: &mut [u8]) -> io::Result<u32> {
        let mut returned = 0u32;
        let (ptr, size) = if out.is_empty() {
            (std::ptr::null_mut(), 0)
        } else {
            (out.as_mut_ptr().cast::<core::ffi::c_void>(), out.len() as u32)
        };
        // SAFETY: `out` outlives the call and its exact size is passed (or
        // NULL and 0); `returned` receives the byte count.
        let ok = unsafe {
            DeviceIoControl(h, code, std::ptr::null(), 0, ptr, size, &mut returned, std::ptr::null_mut())
        };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(returned) }
    }

    /// The extents of a volume device, through a zero-access handle.
    pub fn volume_extents(path: &str) -> Option<Vec<Extent>> {
        let h = open(path.trim_end_matches('\\'), 0, SHARE_RW).ok()?;
        let mut buf = [0u8; 8 + 24 * 32];
        let got = match control(h.0, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &mut buf) {
            Ok(n) => n as usize,
            // More extents than the buffer holds: the ones that fit are kept.
            Err(e) if e.raw_os_error() == Some(ERROR_MORE_DATA as i32) => buf.len(),
            Err(_) => return None,
        };
        Some(parse_extents(&buf, got))
    }

    /// `\\?\Volume{GUID}` of every volume of the system (no trailing slash).
    fn volumes() -> Vec<String> {
        let mut out = Vec::new();
        let mut buf = [0u16; 64];
        // SAFETY: `buf` outlives the call and its length is passed.
        let h = unsafe { FindFirstVolumeW(buf.as_mut_ptr(), buf.len() as u32) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return out;
        }
        loop {
            out.push(text(&buf).trim_end_matches('\\').to_string());
            // SAFETY: `h` is the live search handle; `buf` as above.
            if unsafe { FindNextVolumeW(h, buf.as_mut_ptr(), buf.len() as u32) } == 0 {
                break;
            }
        }
        // SAFETY: `h` came from FindFirstVolumeW and is closed once.
        unsafe { FindVolumeClose(h) };
        out
    }

    /// The places Windows shows a volume at (`D:\`, `E:\mnt\`).
    fn mount_names(volume: &str) -> Vec<String> {
        let name = wide(&format!("{}\\", volume.trim_end_matches('\\')));
        let mut buf = vec![0u16; 2048];
        let mut needed = 0u32;
        // SAFETY: both buffers outlive the call and their sizes are passed.
        let ok = unsafe {
            GetVolumePathNamesForVolumeNameW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, &mut needed)
        };
        if ok == 0 {
            return Vec::new();
        }
        buf.split(|&c| c == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf16_lossy(s).trim_end_matches('\\').to_string())
            .collect()
    }

    /// What to call a volume on screen: its mount names, else its own name.
    fn display(volume: &str) -> String {
        let names = mount_names(volume);
        if names.is_empty() { volume.to_string() } else { names.join(", ") }
    }

    /// Whether the volume shares bytes with the range.
    fn overlaps(volume: &str, disk: u32, base: u64, len: u64) -> bool {
        volume_extents(volume).is_some_and(|ex| ex.iter().any(|e| e.overlaps(disk, base, len)))
    }

    fn lock_handle(h: HANDLE, show: &str) -> Result<(), LockFail> {
        let mut last = None;
        for i in 0..LOCK_TRIES {
            match control(h, FSCTL_LOCK_VOLUME, &mut []) {
                Ok(_) => {
                    last = None;
                    break;
                }
                Err(e) => last = Some(e),
            }
            if i + 1 < LOCK_TRIES {
                std::thread::sleep(std::time::Duration::from_millis(LOCK_PAUSE_MS));
            }
        }
        if last.is_some() {
            return Err(LockFail::Busy(show.to_string()));
        }
        control(h, FSCTL_DISMOUNT_VOLUME, &mut [])
            .map(|_| ())
            .map_err(|e| LockFail::Other(show.to_string(), e.to_string()))
    }

    pub fn acquire(path: &str, base: u64, len: u64) -> Result<usize, LockFail> {
        let Some(disk) = physical_drive_number(path) else {
            if is_volume_path(path) {
                // Tried and given back: the writing handle takes the lock.
                let show = display_of_path(path);
                let h = open(path.trim_end_matches('\\'), GENERIC_READ | GENERIC_WRITE, SHARE_RW)
                    .map_err(|e| open_fail(&show, &e))?;
                lock_handle(h.0, &show)?;
                let _ = control(h.0, FSCTL_UNLOCK_VOLUME, &mut []);
            }
            return Ok(0);
        };
        let mut taken: Vec<(usize, String)> = Vec::new();
        let result: Result<(), LockFail> = (|| {
            for volume in volumes() {
                if !overlaps(&volume, disk, base, len) {
                    continue;
                }
                let show = display(&volume);
                let h = open(&volume, GENERIC_READ | GENERIC_WRITE, SHARE_RW).map_err(|e| open_fail(&show, &e))?;
                lock_handle(h.0, &show)?;
                let raw = h.0 as usize;
                std::mem::forget(h);
                taken.push((raw, show));
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                let n = taken.len();
                held().extend(taken);
                Ok(n)
            }
            Err(e) => {
                for (raw, _) in taken {
                    release(raw);
                }
                Err(e)
            }
        }
    }

    fn open_fail(show: &str, e: &io::Error) -> LockFail {
        if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) {
            LockFail::Access(show.to_string())
        } else {
            LockFail::Other(show.to_string(), e.to_string())
        }
    }

    /// The name on screen of a volume device path.
    fn display_of_path(path: &str) -> String {
        let p = path.trim().replace('/', "\\");
        let rest = p.trim_start_matches('\\').trim_start_matches(['.', '?']).trim_start_matches('\\');
        if rest.len() == 2 && rest.ends_with(':') { rest.to_ascii_uppercase() } else { display(&p) }
    }

    /// Unlocks and closes a held volume handle.
    pub fn release(raw: usize) {
        let h = raw as HANDLE;
        let _ = control(h, FSCTL_UNLOCK_VOLUME, &mut []);
        drop(Owned(h));
    }

    pub fn prepare_write_handle(file: &File, path: &str) -> io::Result<()> {
        let h = file.as_raw_handle();
        // Reaching the last sectors of a volume or disk; a device that does
        // not know the request still works for the rest.
        let _ = control(h, FSCTL_ALLOW_EXTENDED_DASD_IO, &mut []);
        if is_volume_path(path) {
            let show = display_of_path(path);
            lock_handle(h, &show).map_err(LockFail::into_io)?;
        }
        Ok(())
    }

    /// Name and number of every running process.
    fn processes() -> Vec<(u32, String)> {
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
        };
        let mut out = Vec::new();
        // SAFETY: a snapshot request without arguments.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return out;
        }
        // SAFETY: an all-zero PROCESSENTRY32W is valid; dwSize is set below.
        let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: `snap` is live and `e` has its size set.
        let mut more = unsafe { Process32FirstW(snap, &mut e) } != 0;
        while more {
            out.push((e.th32ProcessID, text(&e.szExeFile)));
            // SAFETY: as above.
            more = unsafe { Process32NextW(snap, &mut e) } != 0;
        }
        // SAFETY: `snap` came from CreateToolhelp32Snapshot and is closed once.
        unsafe { CloseHandle(snap) };
        out
    }

    /// The processes that use `path` (a file), through the Restart Manager.
    fn file_holders(path: &str) -> Vec<String> {
        use windows_sys::Win32::System::RestartManager::{
            RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources, RmStartSession,
        };
        let mut session = 0u32;
        let mut key = [0u16; 33];
        // SAFETY: `session` and `key` outlive the call; the key holds 32 characters and a NUL.
        if unsafe { RmStartSession(&mut session, 0, key.as_mut_ptr()) } != 0 {
            return Vec::new();
        }
        let name = wide(path);
        let files = [name.as_ptr()];
        // SAFETY: `files` holds one NUL-terminated name that outlives the call.
        let reg = unsafe { RmRegisterResources(session, 1, files.as_ptr(), 0, std::ptr::null(), 0, std::ptr::null()) };
        let mut pids: Vec<u32> = Vec::new();
        if reg == 0 {
            let (mut needed, mut have, mut reasons) = (0u32, 0u32, 0u32);
            // SAFETY: the first call asks only for the count (no buffer).
            let first = unsafe { RmGetList(session, &mut needed, &mut have, std::ptr::null_mut(), &mut reasons) };
            if first == ERROR_MORE_DATA && needed > 0 {
                let count = needed.min(64);
                // SAFETY: an all-zero RM_PROCESS_INFO is valid (plain integers and arrays).
                let mut list: Vec<RM_PROCESS_INFO> = vec![unsafe { std::mem::zeroed() }; count as usize];
                have = count;
                // SAFETY: `list` holds `have` entries and outlives the call.
                let got = unsafe { RmGetList(session, &mut needed, &mut have, list.as_mut_ptr(), &mut reasons) };
                if got == 0 || got == ERROR_MORE_DATA {
                    pids = list.iter().take(have.min(count) as usize).map(|p| p.Process.dwProcessId).collect();
                }
            }
        }
        // SAFETY: the session was started above.
        unsafe { RmEndSession(session) };
        let me = std::process::id();
        let all = processes();
        let mut names: Vec<String> = Vec::new();
        for pid in pids.into_iter().filter(|p| *p != me) {
            let n = all.iter().find(|(p, _)| *p == pid).map_or_else(|| format!("pid {pid}"), |(_, n)| n.clone());
            if !names.contains(&n) {
                names.push(n);
            }
        }
        names
    }

    pub fn in_use(path: &str, base: u64, len: u64) -> Vec<UseKind> {
        let mut out = Vec::new();
        let device = crate::disk::is_device_path(path);
        if device {
            let mounted = if let Some(disk) = physical_drive_number(path) {
                let mut names: Vec<String> = Vec::new();
                for volume in volumes() {
                    if overlaps(&volume, disk, base, len) {
                        names.extend(mount_names(&volume).into_iter().filter(|n| !n.is_empty()));
                    }
                }
                names
            } else if is_volume_path(path) {
                let s = display_of_path(path);
                if s.starts_with('\\') { Vec::new() } else { vec![s] }
            } else {
                Vec::new()
            };
            if !mounted.is_empty() {
                out.push(UseKind::Mounted(mounted));
            }
        }
        // The probe is the open the write will make: a refusal for sharing
        // means another process holds the file or device without sharing it
        // for writing.
        let probe = open(path, GENERIC_READ | GENERIC_WRITE, SHARE_ALL);
        if let Err(e) = probe {
            if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
                let names = if device {
                    let me = std::process::id();
                    processes().into_iter().filter(|(p, _)| *p != me).map(|(_, n)| n).filter(|n| super::is_hypervisor(n)).collect()
                } else {
                    file_holders(path)
                };
                out.extend(classify_holders(&names, !device));
            }
        }
        out
    }

    pub fn host_extents(path: &str) -> Option<Vec<Extent>> {
        // The first folder that exists: the file is not made yet.
        let mut at = std::path::PathBuf::from(path);
        while !at.exists() {
            if !at.pop() || at.as_os_str().is_empty() {
                at = std::env::current_dir().ok()?;
                break;
            }
        }
        let full = std::fs::canonicalize(&at).ok()?;
        let w = wide(&full.to_string_lossy());
        let mut root = [0u16; 261];
        // SAFETY: both buffers outlive the call and the size is passed.
        if unsafe { GetVolumePathNameW(w.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
            return None;
        }
        let root = text(&root);
        // `\\?\C:\` or `C:\`; shares (`\\server\share\`) have no local extents.
        let plain = root.strip_prefix("\\\\?\\").unwrap_or(&root);
        if plain.starts_with("UNC\\") || plain.starts_with("\\\\") {
            return None;
        }
        let volume = format!("\\\\.\\{}", plain.trim_end_matches('\\'));
        volume_extents(&volume)
    }
}

#[cfg(not(windows))]
mod win {
    use super::{Extent, LockFail, UseKind};
    use std::fs::File;
    use std::io;

    pub fn volume_extents(_path: &str) -> Option<Vec<Extent>> {
        None
    }

    pub fn acquire(_path: &str, _base: u64, _len: u64) -> Result<usize, LockFail> {
        Ok(0)
    }

    pub fn release(_raw: usize) {}

    pub fn prepare_write_handle(_file: &File, _path: &str) -> io::Result<()> {
        Ok(())
    }

    pub fn in_use(_path: &str, _base: u64, _len: u64) -> Vec<UseKind> {
        Vec::new()
    }

    pub fn host_extents(_path: &str) -> Option<Vec<Extent>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_numbers() {
        assert_eq!(physical_drive_number("\\\\.\\PHYSICALDRIVE3"), Some(3));
        assert_eq!(physical_drive_number("//./physicaldrive12"), Some(12));
        assert_eq!(physical_drive_number("\\\\.\\PHYSICALDRIVE"), None);
        assert_eq!(physical_drive_number("\\\\.\\D:"), None);
        assert_eq!(physical_drive_number("\\\\.\\PHYSICALDRIVE1x"), None);
    }

    #[test]
    fn volume_paths() {
        assert!(is_volume_path("\\\\.\\D:"));
        assert!(is_volume_path("\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\"));
        assert!(!is_volume_path("\\\\.\\PHYSICALDRIVE0"));
        assert!(!is_volume_path("D:\\disk.img"));
    }

    #[test]
    fn extents_parse_and_overlap() {
        let mut buf = vec![0u8; 8 + 48];
        buf[0] = 2;
        // extent 0: disk 1, start 1 MiB, length 4 MiB
        buf[8..12].copy_from_slice(&1u32.to_le_bytes());
        buf[16..24].copy_from_slice(&(1u64 << 20).to_le_bytes());
        buf[24..32].copy_from_slice(&(4u64 << 20).to_le_bytes());
        // extent 1: disk 2, start 0, length 1 GiB
        buf[32..36].copy_from_slice(&2u32.to_le_bytes());
        buf[48..56].copy_from_slice(&(1u64 << 30).to_le_bytes());
        let ex = parse_extents(&buf, buf.len());
        assert_eq!(ex.len(), 2);
        assert_eq!(ex[0], Extent { disk: 1, start: 1 << 20, len: 4 << 20 });
        assert!(ex[0].overlaps(1, 0, (1 << 20) + 1));
        assert!(!ex[0].overlaps(1, 0, 1 << 20));
        assert!(!ex[0].overlaps(1, 5 << 20, 10));
        assert!(!ex[0].overlaps(2, 0, 1 << 30));
        assert!(ex[1].overlaps(2, 1 << 29, 10));
        // A short answer gives only the extents that are whole.
        assert_eq!(parse_extents(&buf, 8 + 24).len(), 1);
        assert!(parse_extents(&buf, 4).is_empty());
    }

    #[test]
    fn hypervisors_are_told_from_other_programs() {
        assert!(is_hypervisor("VMware-VMX.EXE"));
        assert!(is_hypervisor("qemu-system-x86_64.exe"));
        assert!(!is_hypervisor("explorer.exe"));
        let names = vec!["vmware-vmx.exe".to_string(), "backup.exe".to_string()];
        assert_eq!(
            classify_holders(&names, true),
            vec![UseKind::VmFile(vec!["vmware-vmx.exe".into()]), UseKind::Process(vec!["backup.exe".into()])]
        );
        assert_eq!(
            classify_holders(&names[..1], false),
            vec![UseKind::VmDisk(vec!["vmware-vmx.exe".into()])]
        );
        assert_eq!(classify_holders(&[], true), vec![UseKind::Process(Vec::new())]);
    }

    #[test]
    fn images_need_no_lock() {
        assert_eq!(acquire("disk.img", 0, 0).ok(), Some(0));
        release_all();
        assert_eq!(held_count(), 0);
    }
}
