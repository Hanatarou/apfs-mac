//! diskenum — the disks offered in the drop list, enumerated without rights.
//!
//! Everything here opens disks with **zero access** (`dwDesiredAccess = 0`),
//! which any user is allowed to do: such a handle can only be used to query
//! attributes, never to read or write. Sizes come from
//! `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`. Opening a disk for reading or writing
//! stays in [`crate::disk::FileSource`], where Windows requires
//! Administrator — that step is explicit and guarded by the write-mode
//! checkbox in the UI.


/// One selectable disk in the drop list.
#[derive(Debug, Clone)]
pub struct DiskChoice {
    /// Short display name: `PhysicalDrive0`, `sda`, `nvme0n1`, ...
    pub name: String,
    /// Path handed to `FileSource::open` when the user picks this disk.
    pub path: String,
    /// Kind of medium reported by the OS, when available.
    pub media: MediaKind,
    /// Total size in bytes, when the OS reports it.
    pub size: Option<u64>,
    /// Make and model the disk reports (`Samsung SSD 970`), or empty.
    pub model: String,
    /// The Windows volumes on the disk (screen only, never written to the log).
    pub windows: Vec<WinVolume>,
}

/// A volume Windows has given a drive letter.
#[derive(Debug, Clone)]
pub struct WinVolume {
    pub letter: char,
    /// Volume label, possibly empty.
    pub label: String,
    /// Filesystem name Windows reports (`NTFS`, `FAT32`), possibly empty.
    pub fs: String,
    /// Partition number on the disk (0 when Windows does not say).
    pub partition: u32,
    /// Size of the partition in bytes (0 when unknown).
    pub size: u64,
}

/// Kind of medium.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    /// Non-removable (an internal disk).
    Fixed,
    /// Removable (USB enclosure, card reader, ...).
    Removable,
    /// The OS did not say.
    Unknown,
}

/// How many `PhysicalDrive<n>` numbers the Windows scan tries.
#[cfg(windows)]
const MAX_PHYSICAL_DRIVES: u32 = 64;

/// Lists the disks visible to the current user, sorted by path.
///
/// This never opens a disk for reading or writing, so it works without
/// Administrator rights even on Windows.
pub fn list_disks() -> Vec<DiskChoice> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        let letters = windows_letters();
        for n in 0..MAX_PHYSICAL_DRIVES {
            let path = format!("\\\\.\\PHYSICALDRIVE{n}");
            if let Some((media, size)) = probe_windows(&path) {
                out.push(DiskChoice {
                    name: format!("PhysicalDrive{n}"),
                    model: windows_model(&path),
                    windows: letters
                        .iter()
                        .filter(|(disk, _)| *disk == n)
                        .map(|(_, v)| v.clone())
                        .collect(),
                    path,
                    media,
                    size: Some(size),
                });
            }
        }
    }
    #[cfg(unix)]
    {
        if let Ok(rd) = std::fs::read_dir("/dev") {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let is_whole_disk =
                    (name.starts_with("sd") && name.len() <= 4 && !name.contains(char::is_numeric))
                        || (name.starts_with("nvme")
                            && !name.contains('p')
                            && name.matches(char::is_numeric).count() == 1)
                        || name == "mmcblk0";
                if is_whole_disk {
                    out.push(DiskChoice {
                        name: name.clone(),
                        path: format!("/dev/{name}"),
                        media: MediaKind::Unknown,
                        size: None,
                        model: String::new(),
                        windows: Vec::new(),
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// MEDIA_TYPE values of IOCTL_DISK_GET_DRIVE_GEOMETRY (win32 MEDIA_TYPE
/// enum). Declared here with proper names: the generated crate exports them
/// as `FixedMedia`/`RemovableMedia`, which trips the non_upper_case_globals
/// warning when matched as patterns.
#[cfg(windows)]
const MEDIA_TYPE_REMOVABLE: i32 = 0x0000000B;
#[cfg(windows)]
const MEDIA_TYPE_FIXED: i32 = 0x0000000C;

/// Queries the geometry of one `\\.\PHYSICALDRIVE<n>` with a zero-access
/// handle; `None` when the disk is absent or the query fails.
#[cfg(windows)]
#[allow(unsafe_code)] // windows-sys is raw FFI by design; each call is SAFETY-commented.
fn probe_windows(path: &str) -> Option<(MediaKind, u64)> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::IOCTL_DISK_GET_DRIVE_GEOMETRY_EX;

    // A zero-access handle cannot read or write, so nothing can be damaged
    // here; it is allowed without Administrator.
    let handle = open_query(path)?;
    let mut geo: windows_sys::Win32::System::Ioctl::DISK_GEOMETRY_EX =
        unsafe { std::mem::zeroed() };
    let mut returned: u32 = 0;
    // SAFETY: the output buffer `geo` outlives the call and its exact size
    // is passed; `returned` receives the number of bytes written.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            std::ptr::null(),
            0,
            (&mut geo as *mut windows_sys::Win32::System::Ioctl::DISK_GEOMETRY_EX)
                .cast::<core::ffi::c_void>(),
            size_of_val(&geo) as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: `handle` came from CreateFileW above and is closed exactly once.
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        return None;
    }
    let media = match geo.Geometry.MediaType {
        MEDIA_TYPE_FIXED => MediaKind::Fixed,
        MEDIA_TYPE_REMOVABLE => MediaKind::Removable,
        _ => MediaKind::Unknown,
    };
    Some((media, geo.DiskSize.max(0) as u64))
}

/// Opens `path` with a zero-access handle (nothing can be read or written
/// through it); `None` when it cannot be opened.
#[cfg(windows)]
#[allow(unsafe_code)] // windows-sys is raw FFI by design; each call is SAFETY-commented.
fn open_query(path: &str) -> Option<windows_sys::Win32::Foundation::HANDLE> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    let mut wide: Vec<u16> = path.encode_utf16().collect();
    wide.push(0);
    // SAFETY: `wide` is a NUL-terminated UTF-16 buffer that outlives the
    // call; zero access cannot read or write the device.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    (!handle.is_null() && handle != INVALID_HANDLE_VALUE).then_some(handle)
}

/// Make and model of a disk (IOCTL_STORAGE_QUERY_PROPERTY, device
/// descriptor); empty when the disk does not say.
#[cfg(windows)]
#[allow(unsafe_code)] // windows-sys is raw FFI by design; each call is SAFETY-commented.
fn windows_model(path: &str) -> String {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    let Some(handle) = open_query(path) else {
        return String::new();
    };
    // STORAGE_PROPERTY_QUERY { PropertyId: StorageDeviceProperty (0), QueryType: StandardQuery (0), 1 byte }.
    let query = [0u8; 12];
    let mut out = [0u8; 1024];
    let mut returned = 0u32;
    // SAFETY: both buffers outlive the call and their exact sizes are passed.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            query.as_ptr().cast(),
            query.len() as u32,
            out.as_mut_ptr().cast(),
            out.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: `handle` came from CreateFileW and is closed once.
    unsafe { CloseHandle(handle) };
    if ok == 0 || (returned as usize) < 20 {
        return String::new();
    }
    // STORAGE_DEVICE_DESCRIPTOR: VendorIdOffset at 12, ProductIdOffset at 16
    // (offsets of NUL-terminated ASCII strings inside the buffer).
    let text = |at: usize| -> String {
        let off = u32::from_le_bytes([out[at], out[at + 1], out[at + 2], out[at + 3]]) as usize;
        if off == 0 || off >= (returned as usize).min(out.len()) {
            return String::new();
        }
        let end = out[off..]
            .iter()
            .position(|&b| b == 0)
            .map_or(out.len(), |n| off + n);
        String::from_utf8_lossy(&out[off..end]).trim().to_string()
    };
    let (vendor, product) = (text(12), text(16));
    let both = format!("{vendor} {product}");
    both.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The Windows volumes that have a drive letter: (physical disk number,
/// letter, volume label). A volume spread over several disks is listed for
/// each of them.
#[cfg(windows)]
#[allow(unsafe_code)] // windows-sys is raw FFI by design; each call is SAFETY-commented.
fn windows_letters() -> Vec<(u32, WinVolume)> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    let mut out = Vec::new();
    // SAFETY: plain query without arguments.
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root: Vec<u16> = format!("{letter}:\\").encode_utf16().chain([0]).collect();
        // SAFETY: `root` is a NUL-terminated UTF-16 buffer.
        let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
        if kind != DRIVE_FIXED && kind != DRIVE_REMOVABLE {
            continue;
        }
        let Some(handle) = open_query(&format!("\\\\.\\{letter}:")) else {
            continue;
        };
        // VOLUME_DISK_EXTENTS: count (u32), pad, then 24-byte extents whose
        // first u32 is the disk number.
        let mut buf = [0u8; 8 + 24 * 8];
        let mut returned = 0u32;
        // SAFETY: the output buffer outlives the call and its size is passed.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                std::ptr::null(),
                0,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        // PARTITION_INFORMATION_EX: PartitionLength (i64) at 16, PartitionNumber (u32) at 24.
        const IOCTL_DISK_GET_PARTITION_INFO_EX: u32 = 0x0007_0048;
        let mut info = [0u8; 144];
        let mut got_info = 0u32;
        // SAFETY: the output buffer outlives the call and its size is passed.
        let info_ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_DISK_GET_PARTITION_INFO_EX,
                std::ptr::null(),
                0,
                info.as_mut_ptr().cast(),
                info.len() as u32,
                &mut got_info,
                std::ptr::null_mut(),
            )
        } != 0;
        // SAFETY: `handle` came from CreateFileW and is closed once.
        unsafe { CloseHandle(handle) };
        if ok == 0 || returned < 8 {
            continue;
        }
        let (partition, size) = if info_ok && got_info >= 28 {
            let len = i64::from_le_bytes(info[16..24].try_into().unwrap_or([0; 8]));
            let num = u32::from_le_bytes([info[24], info[25], info[26], info[27]]);
            (num, len.max(0) as u64)
        } else {
            (0, 0)
        };
        let count = (u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize).min(8);
        let mut name = [0u16; 64];
        let mut fs_name = [0u16; 32];
        // SAFETY: `root`, `name` and `fs_name` outlive the call; the unused outputs are NULL.
        let got = unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                name.as_mut_ptr(),
                name.len() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };
        let text = |buf: &[u16]| {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            String::from_utf16_lossy(&buf[..end])
        };
        let (label, fs) = if got != 0 {
            (text(&name), text(&fs_name))
        } else {
            (String::new(), String::new())
        };
        for k in 0..count {
            let at = 8 + k * 24;
            if at + 24 > returned as usize {
                break;
            }
            let disk = u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
            let extent = u64::from_le_bytes(buf[at + 16..at + 24].try_into().unwrap_or([0; 8]));
            out.push((
                disk,
                WinVolume {
                    letter,
                    label: label.clone(),
                    fs: fs.clone(),
                    partition,
                    size: if size > 0 { size } else { extent },
                },
            ));
        }
    }
    out
}
