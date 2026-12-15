//! Small helpers shared by every window of the program: UTF-16 strings,
//! message boxes, packed point parameters and the elevation check.

use rawfscore::APP_NAME;

/// A NUL-terminated UTF-16 copy of `s`, ready for a PCWSTR call.
pub fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The low word of a WPARAM (a control id).
pub fn lo(wp: usize) -> u16 {
    (wp & 0xffff) as u16
}

/// A plain message box (only used when the program cannot paint: before the
/// window exists, or when a hard failure happens without a window).
pub fn msgbox(text: &str, flags: u32) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_SETFOREGROUND, MessageBoxW};
    unsafe {
        let t = w(text);
        let c = w(APP_NAME);
        MessageBoxW(
            std::ptr::null_mut(),
            t.as_ptr(),
            c.as_ptr(),
            flags | MB_SETFOREGROUND,
        );
    }
}

/// True when the process runs with an elevated token (Administrator).
/// Listing disks needs no rights; opening a physical disk does, and the
/// status bar says which one of the two is the case.
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev: TOKEN_ELEVATION = std::mem::zeroed();
        let mut ret = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        );
        windows_sys::Win32::Foundation::CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

/// Makes the signed-in user, and not the Administrators group, the owner of
/// the files and folders this process creates. The program runs elevated, and
/// an elevated token names the group as the default owner, so what it copies
/// out would belong to Administrators. Returns the Windows error on failure.
pub fn own_new_files_as_user() -> Result<(), u32> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
    use windows_sys::Win32::Security::{
        GetTokenInformation, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_OWNER, TOKEN_QUERY,
        TOKEN_USER, TokenOwner, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // SAFETY: plain token calls; the buffers outlive each call and the handle
    // is closed on every path.
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            &mut token,
        ) == 0
        {
            return Err(GetLastError());
        }
        let mut need = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut need);
        // Aligned for the TOKEN_USER the call writes at the start.
        let mut buffer = vec![0u64; (need as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            need,
            &mut need,
        );
        let result = if ok == 0 {
            Err(GetLastError())
        } else {
            let user = &*(buffer.as_ptr().cast::<TOKEN_USER>());
            let owner = TOKEN_OWNER {
                Owner: user.User.Sid,
            };
            if SetTokenInformation(
                token,
                TokenOwner,
                (&owner as *const TOKEN_OWNER).cast(),
                size_of::<TOKEN_OWNER>() as u32,
            ) == 0
            {
                Err(GetLastError())
            } else {
                Ok(())
            }
        };
        CloseHandle(token);
        result
    }
}

/// Client coordinates packed in the LPARAM of a mouse message.
pub fn xy(lp: isize) -> (i32, i32) {
    (
        (lp & 0xffff) as i16 as i32,
        ((lp >> 16) & 0xffff) as i16 as i32,
    )
}

/// True when the point is inside the rectangle.
pub fn inside(r: &windows_sys::Win32::Foundation::RECT, x: i32, y: i32) -> bool {
    x >= r.left && x < r.right && y >= r.top && y < r.bottom
}

/// Window style of a skinned popup: a caption with the close button.
pub const POPUP_CAPTION: u32 =
    windows_sys::Win32::UI::WindowsAndMessaging::WS_POPUP
        | windows_sys::Win32::UI::WindowsAndMessaging::WS_CAPTION
        | windows_sys::Win32::UI::WindowsAndMessaging::WS_SYSMENU;

/// The folder that holds `path` (a `/` path); the root holds itself.
pub fn parent_dir(path: &str) -> String {
    match path.rsplit_once('/') {
        Some(("", _)) | None => "/".to_string(),
        Some((dir, _)) => dir.to_string(),
    }
}
