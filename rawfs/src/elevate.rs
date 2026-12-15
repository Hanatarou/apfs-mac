//! elevate — one-click restart with Administrator rights (Windows).
//!
//! The disk drop list works without special rights (zero-access handles),
//! but opening a whole physical disk to actually read or write it requires
//! Administrator on Windows: without it the open fails with os error 5
//! ("Access denied"). When that happens the UI shows a "Restart as
//! administrator" button; this module performs the relaunch through
//! `ShellExecuteW` with the `runas` verb, which triggers the UAC prompt.
//! Everything is a no-op on other platforms.

/// Relaunches this program with Administrator rights.
///
/// `Ok(true)` means the elevated process was launched and this instance
/// should exit; `Ok(false)` means the platform does not support elevation;
/// `Err` explains the failure (typically the user declined the UAC prompt).
pub fn restart_elevated() -> Result<bool, String> {
    #[cfg(windows)]
    {
        windows_restart_elevated()
    }
    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)] // windows-sys is raw FFI by design; each call is SAFETY-commented.
fn windows_restart_elevated() -> Result<bool, String> {
    use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let mut buf = [0u16; 1024];
    // SAFETY: `buf` is a valid UTF-16 buffer with its size passed in; a NULL
    // module handle asks for the path of the running executable itself.
    let n = unsafe { GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) }
        as usize;
    if n == 0 || n == buf.len() {
        return Err("could not locate the running executable".to_string());
    }
    let exe: Vec<u16> = String::from_utf16_lossy(&buf[..n])
        .encode_utf16()
        .chain([0])
        .collect();
    let verb: Vec<u16> = "runas".encode_utf16().chain([0]).collect();

    // SAFETY: every string pointer is a NUL-terminated UTF-16 buffer that
    // outlives the call; the parameters we do not use are NULL. The return
    // value above 32 means the elevated process was launched successfully.
    let ret = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            exe.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    } as isize;
    if ret > 32 {
        Ok(true)
    } else {
        Err(format!(
            "UAC declined or failed (ShellExecuteW returned {ret})"
        ))
    }
}
