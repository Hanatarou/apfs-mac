//! Where a drag out of the window is let go. The drop source asks, when the
//! button is released, what is under the cursor: an Explorer folder window or
//! the desktop, on empty space, is a place the program can copy to itself,
//! with its own progress window. Anything else keeps the virtual files, which
//! the target copies.
//!
//! Every step is written to the diagnostic log and any doubt means "not
//! sure": the drag then goes on as before.
use crate::dragout::dlog;
use core::cell::Cell;
use core::ffi::c_void;
use core::ptr::null_mut;
use windows_sys::core::GUID;

type Hwnd = *mut c_void;
type Hresult = i32;

const S_OK: Hresult = 0;
const E_NOINTERFACE: Hresult = 0x8000_4002_u32 as i32;
const E_POINTER: Hresult = 0x8000_4003_u32 as i32;
/// The drag is over and the data is not taken.
const DRAGDROP_S_CANCEL: Hresult = 0x0004_0101;
/// The drag is over and the data is dropped.
const DRAGDROP_S_DROP: Hresult = 0x0004_0100;
const DRAGDROP_S_USEDEFAULTCURSORS: Hresult = 0x0004_0102;

const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_C000_000000000046);
const IID_IDROPSOURCE: GUID = GUID::from_u128(0x00000121_0000_0000_C000_000000000046);
const CLSID_SHELLWINDOWS: GUID = GUID::from_u128(0x9BA05972_F6A8_11CF_A442_00A0C90A8F39);
const IID_ISHELLWINDOWS: GUID = GUID::from_u128(0x85CB6900_4D95_11CF_960C_0080C7F4EE85);
const IID_ISERVICEPROVIDER: GUID = GUID::from_u128(0x6D5140C1_7436_11CE_8034_00AA006009FA);
const SID_STOPLEVELBROWSER: GUID = GUID::from_u128(0x4C96BE40_915C_11CF_99D3_00AA004AE837);
const IID_ISHELLBROWSER: GUID = GUID::from_u128(0x000214E2_0000_0000_C000_000000000046);
const IID_IFOLDERVIEW: GUID = GUID::from_u128(0xCDE725B0_CCC9_4519_917E_325D72FAB4CE);
const IID_IPERSISTFOLDER2: GUID = GUID::from_u128(0x1AC3D9F0_175C_11D1_95BE_00609797EA4F);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Point {
    x: i32,
    y: i32,
}

/// A VARIANT (24 bytes on x64) holding a 32-bit integer.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Variant {
    vt: u16,
    reserved: [u16; 3],
    value: i64,
    extra: i64,
}

impl Variant {
    fn int(v: i32) -> Variant {
        Variant {
            vt: 3, // VT_I4
            value: i64::from(v),
            ..Variant::default()
        }
    }

    fn long(&self) -> i32 {
        self.value as i32
    }
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetCursorPos(point: *mut Point) -> i32;
    fn WindowFromPoint(point: Point) -> Hwnd;
    fn GetAncestor(hwnd: Hwnd, flags: u32) -> Hwnd;
    fn IsChild(parent: Hwnd, child: Hwnd) -> i32;
    fn GetClassNameW(hwnd: Hwnd, text: *mut u16, max: i32) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoCreateInstance(
        class: *const GUID,
        outer: *mut c_void,
        context: u32,
        iid: *const GUID,
        out: *mut *mut c_void,
    ) -> Hresult;
    fn CoTaskMemFree(memory: *mut c_void);
}

#[link(name = "oleacc")]
unsafe extern "system" {
    fn AccessibleObjectFromPoint(
        point: Point,
        object: *mut *mut c_void,
        child: *mut Variant,
    ) -> Hresult;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetPathFromIDListW(list: *const c_void, path: *mut u16) -> i32;
    fn SHGetFolderPathW(
        owner: Hwnd,
        csidl: i32,
        token: *mut c_void,
        flags: u32,
        path: *mut u16,
    ) -> Hresult;
}

// ---- COM helpers ----------------------------------------------------------

/// The `index`-th entry of the vtable of a COM object.
unsafe fn method(object: *mut c_void, index: usize) -> *const c_void {
    let vtable = *object.cast::<*const *const c_void>();
    *vtable.add(index)
}

/// A COM pointer released when it goes out of scope.
struct Com(*mut c_void);

impl Com {
    fn new(p: *mut c_void) -> Option<Com> {
        (!p.is_null()).then_some(Com(p))
    }

    /// QueryInterface.
    unsafe fn query(&self, iid: &GUID) -> Option<Com> {
        let f: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> Hresult =
            core::mem::transmute(method(self.0, 0));
        let mut out = null_mut();
        let hr = f(self.0, iid, &mut out);
        if hr < 0 { None } else { Com::new(out) }
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        // SAFETY: owns one reference; Release is the third entry.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void) -> u32 =
                core::mem::transmute(method(self.0, 2));
            f(self.0);
        }
    }
}

fn class_of(hwnd: Hwnd) -> String {
    let mut text = [0u16; 128];
    // SAFETY: the buffer length is passed.
    let n = unsafe { GetClassNameW(hwnd, text.as_mut_ptr(), 128) };
    String::from_utf16_lossy(&text[..n.max(0) as usize])
}

fn wide_path(text: &[u16]) -> String {
    let n = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    String::from_utf16_lossy(&text[..n])
}

// ---- what is under the cursor ---------------------------------------------

/// The folder of the active tab of the Explorer window `root` that holds
/// `child` (the window under the cursor), through the shell's own list of
/// open windows.
unsafe fn explorer_folder(root: Hwnd, child: Hwnd) -> Option<String> {
    let mut raw = null_mut();
    let hr = CoCreateInstance(
        &CLSID_SHELLWINDOWS,
        null_mut(),
        4,
        &IID_ISHELLWINDOWS,
        &mut raw,
    );
    if hr < 0 {
        dlog(&format!("  ShellWindows: 0x{:08X}", hr as u32));
        return None;
    }
    let windows = Com::new(raw)?;
    let count: unsafe extern "system" fn(*mut c_void, *mut i32) -> Hresult =
        core::mem::transmute(method(windows.0, 7));
    let item: unsafe extern "system" fn(*mut c_void, Variant, *mut *mut c_void) -> Hresult =
        core::mem::transmute(method(windows.0, 8));
    let mut n = 0;
    if count(windows.0, &mut n) < 0 {
        return None;
    }
    let mut found: Option<String> = None;
    for i in 0..n {
        let mut dispatch = null_mut();
        if item(windows.0, Variant::int(i), &mut dispatch) < 0 {
            continue;
        }
        let Some(dispatch) = Com::new(dispatch) else {
            continue;
        };
        let Some(provider) = dispatch.query(&IID_ISERVICEPROVIDER) else {
            continue;
        };
        let service: unsafe extern "system" fn(
            *mut c_void,
            *const GUID,
            *const GUID,
            *mut *mut c_void,
        ) -> Hresult = core::mem::transmute(method(provider.0, 3));
        let mut browser = null_mut();
        if service(
            provider.0,
            &SID_STOPLEVELBROWSER,
            &IID_ISHELLBROWSER,
            &mut browser,
        ) < 0
        {
            continue;
        }
        let Some(browser) = Com::new(browser) else {
            continue;
        };
        let window: unsafe extern "system" fn(*mut c_void, *mut Hwnd) -> Hresult =
            core::mem::transmute(method(browser.0, 3));
        let mut tab = null_mut();
        if window(browser.0, &mut tab) < 0 || tab.is_null() {
            continue;
        }
        // The window must be the one under the cursor, and the tab the one
        // that shows what is under it.
        if GetAncestor(tab, 2) != root || (tab != child && IsChild(tab, child) == 0) {
            continue;
        }
        let active_view: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> Hresult =
            core::mem::transmute(method(browser.0, 15));
        let mut view = null_mut();
        if active_view(browser.0, &mut view) < 0 {
            continue;
        }
        let Some(view) = Com::new(view) else {
            continue;
        };
        let Some(folder_view) = view.query(&IID_IFOLDERVIEW) else {
            continue;
        };
        let get_folder: unsafe extern "system" fn(
            *mut c_void,
            *const GUID,
            *mut *mut c_void,
        ) -> Hresult = core::mem::transmute(method(folder_view.0, 5));
        let mut persist = null_mut();
        if get_folder(folder_view.0, &IID_IPERSISTFOLDER2, &mut persist) < 0 {
            continue;
        }
        let Some(persist) = Com::new(persist) else {
            continue;
        };
        let current: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> Hresult =
            core::mem::transmute(method(persist.0, 5));
        let mut list = null_mut();
        if current(persist.0, &mut list) < 0 || list.is_null() {
            continue;
        }
        let mut path = [0u16; 260];
        let ok = SHGetPathFromIDListW(list, path.as_mut_ptr());
        CoTaskMemFree(list);
        if ok == 0 {
            dlog("  the folder has no path on disk");
            return None;
        }
        let here = wide_path(&path);
        match &found {
            Some(other) if *other != here => {
                dlog("  two tabs match: not sure");
                return None;
            }
            _ => found = Some(here),
        }
    }
    found
}

/// The signed-in user's Desktop folder.
unsafe fn desktop_folder() -> Option<String> {
    let mut path = [0u16; 260];
    // CSIDL_DESKTOPDIRECTORY
    let hr = SHGetFolderPathW(null_mut(), 0x10, null_mut(), 0, path.as_mut_ptr());
    (hr >= 0).then(|| wide_path(&path))
}

/// Whether the cursor is over an item (a file or folder icon) and not over
/// empty space of the view. When in doubt, it is over an item.
unsafe fn over_item(at: Point) -> bool {
    let mut object = null_mut();
    let mut child = Variant::default();
    let hr = AccessibleObjectFromPoint(at, &mut object, &mut child);
    let Some(object) = Com::new(object).filter(|_| hr >= 0) else {
        dlog(&format!("  accessibility: 0x{:08X}", hr as u32));
        return true;
    };
    // IAccessible::get_accRole is the 14th entry.
    let role: unsafe extern "system" fn(*mut c_void, Variant, *mut Variant) -> Hresult =
        core::mem::transmute(method(object.0, 13));
    let mut found = Variant::default();
    let hr = role(object.0, child, &mut found);
    if hr < 0 {
        dlog(&format!("  accessibility role: 0x{:08X}", hr as u32));
        return true;
    }
    let (id, kind) = (child.long(), found.long());
    dlog(&format!("  under the cursor: role {kind}, child {id}"));
    // window, client, pane and list, as the object itself.
    !(id == 0 && matches!(kind, 9 | 10 | 16 | 33))
}

/// The host folder a drag let go right now would be copied into by the
/// program, if the place is certain.
fn direct_target() -> Option<String> {
    // SAFETY: plain Win32 and COM calls on this (the window's) thread.
    unsafe {
        let mut at = Point::default();
        if GetCursorPos(&mut at) == 0 {
            return None;
        }
        let under = WindowFromPoint(at);
        if under.is_null() {
            return None;
        }
        let root = GetAncestor(under, 2); // GA_ROOT
        let (root_class, under_class) = (class_of(root), class_of(under));
        dlog(&format!("released: window {root_class} / {under_class}"));
        let view = matches!(
            under_class.as_str(),
            "DirectUIHWND" | "SysListView32" | "SHELLDLL_DefView"
        );
        if !view {
            return None;
        }
        let folder = match root_class.as_str() {
            "CabinetWClass" => explorer_folder(root, under),
            "Progman" | "WorkerW" => desktop_folder(),
            _ => None,
        }?;
        if over_item(at) {
            dlog("  over an item: Explorer decides");
            return None;
        }
        if !std::path::Path::new(&folder).is_dir() {
            dlog("  not a folder on disk");
            return None;
        }
        dlog("  copy by the program into the folder");
        Some(folder)
    }
}

// ---- the drop source --------------------------------------------------------

#[repr(C)]
struct SourceVtbl {
    query: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> Hresult,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    query_continue: unsafe extern "system" fn(*mut c_void, i32, u32) -> Hresult,
    feedback: unsafe extern "system" fn(*mut c_void, u32) -> Hresult,
}

#[repr(C)]
struct Source {
    vtbl: *const SourceVtbl,
    refs: Cell<u32>,
}

static SOURCE_VTBL: SourceVtbl = SourceVtbl {
    query,
    add_ref,
    release,
    query_continue,
    feedback,
};

/// What `query_continue` decided: the folder to copy into.
static CHOSEN: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
/// Whether the program copies by itself (off only for the nested drag).
static ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// A new drop source (one reference, the caller's). With `direct` the
/// program copies to Explorer folders and the desktop by itself.
pub fn new_source(direct: bool) -> *mut c_void {
    ENABLED.store(direct, std::sync::atomic::Ordering::Relaxed);
    *CHOSEN.lock().unwrap_or_else(|e| e.into_inner()) = None;
    Box::into_raw(Box::new(Source {
        vtbl: &SOURCE_VTBL,
        refs: Cell::new(1),
    }))
    .cast()
}

/// The folder chosen when the button was released, once.
pub fn take_chosen() -> Option<String> {
    CHOSEN.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// Releases a source made by `new_source`.
///
/// # Safety
/// `source` came from `new_source` and is not used afterwards.
pub unsafe fn release_source(source: *mut c_void) {
    release(source);
}

unsafe extern "system" fn query(
    this: *mut c_void,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> Hresult {
    if iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    let want = &*iid;
    let same = |a: &GUID, b: &GUID| {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    };
    if same(want, &IID_IUNKNOWN) || same(want, &IID_IDROPSOURCE) {
        *out = this;
        add_ref(this);
        S_OK
    } else {
        *out = null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn add_ref(this: *mut c_void) -> u32 {
    let s = &*this.cast::<Source>();
    s.refs.set(s.refs.get() + 1);
    s.refs.get()
}

unsafe extern "system" fn release(this: *mut c_void) -> u32 {
    let s = &*this.cast::<Source>();
    let left = s.refs.get() - 1;
    s.refs.set(left);
    if left == 0 {
        drop(Box::from_raw(this.cast::<Source>()));
    }
    left
}

unsafe extern "system" fn query_continue(_: *mut c_void, escape: i32, keys: u32) -> Hresult {
    std::panic::catch_unwind(|| {
        if escape != 0 {
            dlog("Esc pressed: drag cancelled");
            return DRAGDROP_S_CANCEL;
        }
        // MK_LBUTTON: still held.
        if keys & 1 != 0 {
            return S_OK;
        }
        if !ENABLED.load(std::sync::atomic::Ordering::Relaxed) {
            dlog("released; copying by the program is off");
            return DRAGDROP_S_DROP;
        }
        match direct_target() {
            Some(folder) => {
                *CHOSEN.lock().unwrap_or_else(|e| e.into_inner()) = Some(folder);
                DRAGDROP_S_CANCEL
            }
            None => DRAGDROP_S_DROP,
        }
    })
    .unwrap_or(DRAGDROP_S_DROP)
}

unsafe extern "system" fn feedback(_: *mut c_void, _: u32) -> Hresult {
    DRAGDROP_S_USEDEFAULTCURSORS
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn the_source_answers_the_keys() {
        // SAFETY: calls through the vtable of an object made here.
        unsafe {
            let source = new_source(false);
            let table = &*(*source.cast::<Source>()).vtbl;
            // Escape cancels, a held button goes on, a released one drops
            // (the program's own copy is off here).
            assert_eq!((table.query_continue)(source, 1, 1), DRAGDROP_S_CANCEL);
            assert_eq!((table.query_continue)(source, 0, 1), S_OK);
            assert_eq!((table.query_continue)(source, 0, 0), DRAGDROP_S_DROP);
            assert_eq!(take_chosen(), None);
            assert_eq!((table.feedback)(source, 1), DRAGDROP_S_USEDEFAULTCURSORS);
            // It answers for IDropSource and for nothing it does not know.
            let mut out = null_mut();
            assert_eq!((table.query)(source, &IID_IDROPSOURCE, &mut out), S_OK);
            assert_eq!(out, source);
            (table.release)(out);
            assert_eq!(
                (table.query)(source, &IID_ISHELLBROWSER, &mut out),
                E_NOINTERFACE
            );
            release_source(source);
        }
    }
}
