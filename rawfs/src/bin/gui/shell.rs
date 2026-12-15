//! Shell pieces: the folder picker, files dropped from Explorer
//! and the off-screen paint used by the header and start page.
use crate::appwin;
use crate::theme::{self, Gfx, Pal};
use crate::util::w;
use core::ffi::c_void;
use core::ptr::null_mut;
use windows_sys::Win32::Foundation::{HWND, RECT};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::Shell::{DragFinish, DragQueryFileW, HDROP};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::{GUID, HRESULT};

const CLSID_FILE_OPEN_DIALOG: GUID = GUID::from_u128(0xDC1C5A9C_E88A_4DDE_A5A1_60F82A20AEF7);
const IID_FILE_OPEN_DIALOG: GUID = GUID::from_u128(0xD57C7288_D4AD_4768_BE02_9D969532D960);

/// Method `index` of a COM object's table.
///
/// # Safety
/// `object` is a live COM pointer and `F` is the signature of that method.
unsafe fn method<F: Copy>(object: *mut c_void, index: usize) -> F {
    let table = *object.cast::<*const *const c_void>();
    core::mem::transmute_copy(&*table.add(index))
}

type Release = unsafe extern "system" fn(*mut c_void) -> u32;
type Show = unsafe extern "system" fn(*mut c_void, HWND) -> HRESULT;
type SetOptions = unsafe extern "system" fn(*mut c_void, u32) -> HRESULT;
type GetOptions = unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT;
type SetTitle = unsafe extern "system" fn(*mut c_void, *const u16) -> HRESULT;
type GetResult = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT;
type GetDisplayName = unsafe extern "system" fn(*mut c_void, i32, *mut *mut u16) -> HRESULT;

/// The Explorer-style dialog in folder mode (address bar, quick access,
/// pasting a path); `None` when cancelled or not a folder of the file system.
pub fn pick_folder(title: &str) -> Option<String> {
    unsafe {
        // COINIT_APARTMENTTHREADED, required by the dialog.
        CoInitializeEx(core::ptr::null(), 2);
        let mut dialog: *mut c_void = null_mut();
        let created = CoCreateInstance(
            &CLSID_FILE_OPEN_DIALOG,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_FILE_OPEN_DIALOG,
            &mut dialog,
        );
        if created < 0 || dialog.is_null() {
            return None;
        }
        let path = show_folder_dialog(dialog, title);
        method::<Release>(dialog, 2)(dialog);
        path
    }
}

/// # Safety
/// `dialog` is a live IFileOpenDialog.
unsafe fn show_folder_dialog(dialog: *mut c_void, title: &str) -> Option<String> {
    // The slots below follow IFileDialog: Show 3, SetOptions 9,
    // GetOptions 10, SetTitle 17, GetResult 20.
    let mut options = 0u32;
    method::<GetOptions>(dialog, 10)(dialog, &mut options);
    // FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR
    method::<SetOptions>(dialog, 9)(dialog, options | 0x20 | 0x40 | 0x8);
    let t = w(title);
    method::<SetTitle>(dialog, 17)(dialog, t.as_ptr());
    if theme::with_native_caption(|| method::<Show>(dialog, 3)(dialog, appwin::main_hwnd())) < 0 {
        return None;
    }
    let mut item: *mut c_void = null_mut();
    if method::<GetResult>(dialog, 20)(dialog, &mut item) < 0 || item.is_null() {
        return None;
    }
    // IShellItem::GetDisplayName (slot 5) with SIGDN_FILESYSPATH.
    let mut text: *mut u16 = null_mut();
    let ok = method::<GetDisplayName>(item, 5)(item, 0x8005_8000_u32 as i32, &mut text) >= 0;
    method::<Release>(item, 2)(item);
    if !ok || text.is_null() {
        return None;
    }
    let mut len = 0;
    while *text.add(len) != 0 {
        len += 1;
    }
    let path = String::from_utf16_lossy(core::slice::from_raw_parts(text, len));
    CoTaskMemFree(text.cast_const().cast());
    (!path.is_empty()).then_some(path)
}

/// Lets Explorer drop files on the window, also when it runs elevated. The
/// window itself takes its drops through OLE (`dropin`), which is what lets
/// virtual files from other programs in too.
pub fn accept_drops(hwnd: HWND) {
    unsafe {
        // WM_DROPFILES, WM_COPYDATA, WM_COPYGLOBALDATA; 1 = MSGFLT_ALLOW.
        for msg in [0x233u32, 0x4A, 0x49] {
            ChangeWindowMessageFilterEx(hwnd, msg, 1, null_mut());
        }
    }
}

/// The paths of a WM_DROPFILES message.
pub fn dropped_files(wparam: usize) -> Vec<String> {
    let drop = wparam as HDROP;
    let mut out = Vec::new();
    unsafe {
        let n = DragQueryFileW(drop, u32::MAX, null_mut(), 0);
        for i in 0..n {
            let len = DragQueryFileW(drop, i, null_mut(), 0) as usize;
            let mut buf = vec![0u16; len + 1];
            DragQueryFileW(drop, i, buf.as_mut_ptr(), buf.len() as u32);
            out.push(String::from_utf16_lossy(&buf[..len]));
        }
        DragFinish(drop);
    }
    out
}

/// Registers the class of a popup window (the second call finds it there).
pub fn ensure_class(name: &str, proc: WNDPROC) {
    unsafe {
        let cls = w(name);
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: proc,
            hInstance: GetModuleHandleW(std::ptr::null()),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            lpszClassName: cls.as_ptr(),
            ..Default::default()
        };
        RegisterClassExW(&wc);
    }
}

/// Registers one of the hand-painted child classes.
pub fn register_class(name: &str, proc: WNDPROC) {
    unsafe {
        let cls = w(name);
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: proc,
            hInstance: GetModuleHandleW(std::ptr::null()),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            lpszClassName: cls.as_ptr(),
            ..Default::default()
        };
        RegisterClassExW(&wc);
    }
}

/// Creates a child window of a registered class.
pub fn create_child(class: &str, parent: HWND, id: i32) -> HWND {
    unsafe {
        let cls = w(class);
        CreateWindowExW(
            0,
            cls.as_ptr(),
            std::ptr::null(),
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
            0,
            0,
            10,
            10,
            parent,
            id as HMENU,
            GetModuleHandleW(std::ptr::null()),
            null_mut(),
        )
    }
}

/// Sizes a skinned popup to the client `wd` x `ht` (scaled pixels) and puts
/// it in the middle of its owner (or of the screen), inside the work area.
pub unsafe fn place_centered(hwnd: HWND, owner: HWND, wd: i32, ht: i32) {
    unsafe {
        let mut outer = RECT::default();
        let mut inner = RECT::default();
        GetWindowRect(hwnd, &mut outer);
        GetClientRect(hwnd, &mut inner);
        let (fw, fh) = (
            outer.right - outer.left - inner.right,
            outer.bottom - outer.top - inner.bottom,
        );
        let mut mi: MONITORINFO = core::mem::zeroed();
        mi.cbSize = size_of::<MONITORINFO>() as u32;
        let base = if owner.is_null() { hwnd } else { owner };
        GetMonitorInfoW(MonitorFromWindow(base, 2 /* NEAREST */), &mut mi);
        let a = mi.rcWork;
        let mut or = a;
        if !owner.is_null() && IsIconic(owner) == 0 {
            GetWindowRect(owner, &mut or);
        }
        let (tw, tht) = (wd + fw, (ht + fh).min(a.bottom - a.top));
        let x = (or.left + (or.right - or.left - tw) / 2).min(a.right - tw).max(a.left);
        let y = (or.top + (or.bottom - or.top - tht) / 2).min(a.bottom - tht).max(a.top);
        SetWindowPos(hwnd, null_mut(), x, y, tw, tht, SWP_NOZORDER);
        theme::skin(hwnd);
        theme::caption_icon(hwnd);
    }
}

/// Shows `hwnd` as a modal popup of `owner` and pumps messages while `running`
/// says so (and the window is there). `handled` sees each message first and
/// answers true for one it consumed. The owner is enabled again at the end.
pub unsafe fn run_modal(
    hwnd: HWND,
    owner: HWND,
    focus: HWND,
    running: impl Fn() -> bool,
    mut handled: impl FnMut(&MSG) -> bool,
) {
    unsafe {
        let was_disabled = !owner.is_null() && EnableWindow(owner, 0) != 0;
        ShowWindow(hwnd, SW_SHOW);
        SetForegroundWindow(hwnd);
        SetFocus(focus);
        let mut msg: MSG = core::mem::zeroed();
        while running() && IsWindow(hwnd) != 0 {
            let got = GetMessageW(&mut msg, null_mut(), 0, 0);
            if got <= 0 {
                if got == 0 {
                    PostQuitMessage(msg.wParam as i32);
                }
                break;
            }
            if handled(&msg) {
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if !owner.is_null() && !was_disabled {
            EnableWindow(owner, 1);
            SetForegroundWindow(owner);
        }
    }
}

/// A borderless EDIT child (the box around it is painted by the parent),
/// in the message font; the caller places it. `extra` adds styles
/// (ES_PASSWORD, say).
pub unsafe fn create_edit(parent: HWND, id: i32, text: &str, extra: u32) -> HWND {
    unsafe {
        let h = CreateWindowExW(
            0,
            w("EDIT").as_ptr(),
            w(text).as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32 | extra,
            0,
            0,
            10,
            10,
            parent,
            id as HMENU,
            GetModuleHandleW(std::ptr::null()),
            null_mut(),
        );
        SendMessageW(h, WM_SETFONT, theme::system_message_font() as usize, 1);
        h
    }
}

/// The answer to WM_CTLCOLOREDIT / WM_CTLCOLORSTATIC of a painted dialog:
/// `ink` text on the card color.
pub unsafe fn control_colors(dc: HDC, pal: &Pal, ink: u32) -> isize {
    unsafe {
        SetTextColor(dc, theme::rgb(ink));
        SetBkColor(dc, theme::rgb(pal.card));
        theme::brush(pal.card) as isize
    }
}

/// WM_PAINT of a page-colored window: the page, the painter and the fonts
/// of the theme are handed to `draw`.
pub fn paint_page(hwnd: HWND, draw: impl FnOnce(HDC, Gfx, Pal, std::rc::Rc<theme::Fonts>, RECT)) {
    paint_buffered(hwnd, |dc, rc| {
        let pal = Pal::get();
        let f = theme::shared();
        let g = Gfx::new(dc);
        theme::page(dc, &g, &rc, &pal);
        draw(dc, g, pal, f, rc);
    });
}

/// WM_PAINT through a bitmap (no flicker), cleared with the page color.
pub fn paint_buffered(hwnd: HWND, draw: impl FnOnce(HDC, RECT)) {
    unsafe {
        let mut ps: PAINTSTRUCT = core::mem::zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        let mut rc = RECT::default();
        GetClientRect(hwnd, &mut rc);
        let dc = CreateCompatibleDC(hdc);
        let bmp = CreateCompatibleBitmap(hdc, rc.right.max(1), rc.bottom.max(1));
        let old = SelectObject(dc, bmp);
        theme::fill(dc, &rc, Pal::get().bg);
        SetBkMode(dc, 1);
        theme::tips_begin();
        draw(dc, rc);
        theme::tips_end(hwnd);
        BitBlt(hdc, 0, 0, rc.right, rc.bottom, dc, 0, 0, SRCCOPY);
        SelectObject(dc, old);
        DeleteObject(bmp);
        DeleteDC(dc);
        EndPaint(hwnd, &ps);
    }
}
