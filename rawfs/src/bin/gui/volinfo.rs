//! The volume information window (Ctrl+I): the facts of the open volume, the
//! mode and, when it is read-only, why. Same look as the message boxes.
use crate::appwin;
use crate::draw::{self, Shape};
use crate::shell;
use crate::theme;
use crate::util::{inside, w, xy, POPUP_CAPTION};
use core::cell::RefCell;
use core::ffi::c_void;
use core::ptr::null_mut;
use rawfscore::app::VolumeInfoView;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyState};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const CLASS: &str = "RawFSManagerVolumeInfo";

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
    fn GlobalLock(mem: *mut c_void) -> *mut c_void;
    fn GlobalUnlock(mem: *mut c_void) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn OpenClipboard(owner: HWND) -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(format: u32, mem: *mut c_void) -> *mut c_void;
    fn CloseClipboard() -> i32;
}

struct State {
    view: VolumeInfoView,
    title: String,
    mode: String,
    /// The words that go with the lists (features).
    features: String,
    /// The note under the list: red items prevent writing.
    note: String,
    labels: Vec<String>,
    rects: Vec<RECT>,
    focus: usize,
    hot: Option<usize>,
    done: bool,
    /// What the copy button puts on the clipboard.
    text: String,
    copied: bool,
}

/// Puts `text` on the clipboard as Unicode text.
fn copy_to_clipboard(owner: HWND, text: &str) {
    // SAFETY: the memory block is handed to the clipboard, which owns it
    // once SetClipboardData succeeds; on failure it is simply leaked (a few
    // hundred bytes).
    unsafe {
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let mem = GlobalAlloc(0x0002 /* GMEM_MOVEABLE */, wide.len() * 2);
        if mem.is_null() {
            return;
        }
        let p = GlobalLock(mem) as *mut u16;
        if p.is_null() {
            return;
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), p, wide.len());
        GlobalUnlock(mem);
        if OpenClipboard(owner) != 0 {
            EmptyClipboard();
            SetClipboardData(13 /* CF_UNICODETEXT */, mem);
            CloseClipboard();
        }
    }
}

/// Shows the window for the open volume (nothing when none is open).
pub fn show() {
    let Some((view, tr)) = appwin::with_app(|app| {
        let v = app.volume_info()?;
        let t = |k: &str| app.lang.tr(k);
        Some((v, [t("info.title"), t("info.rw"), t("info.ro"), t("info.features"), t("info.red_note"), t("info.copy"), t("info.close")]))
    }) else {
        return;
    };
    let [title, rw, ro, features, note, copy, close] = tr;
    let mode = if view.writable { rw } else { ro };
    let text = view.to_text(&mode, &features);
    let text = if view.has_red() { format!("{text}\n{note}\n") } else { text };
    theme::tips_hide();
    let state = Box::new(RefCell::new(State {
        view,
        title,
        mode,
        features,
        note,
        labels: vec![copy, close],
        rects: Vec::new(),
        focus: 1,
        hot: None,
        done: false,
        text,
        copied: false,
    }));
    // SAFETY: the window reads `state` only while it is alive: the pointer
    // is cleared and the window destroyed before this function returns.
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = w(CLASS);
        shell::ensure_class(CLASS, Some(proc));
        let owner = appwin::main_hwnd();
        let hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            w(&state.borrow().title).as_ptr(),
            POPUP_CAPTION,
            0,
            0,
            theme::s(520),
            theme::s(300),
            owner,
            null_mut(),
            hinst,
            null_mut(),
        );
        if hwnd.is_null() {
            return;
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, &*state as *const RefCell<State> as isize);
        let wd = theme::s(520);
        let dc = GetDC(hwnd);
        let ht = content_height(dc, &state.borrow(), wd) + theme::s(70);
        ReleaseDC(hwnd, dc);
        shell::place_centered(hwnd, owner, wd, ht);
        shell::run_modal(hwnd, owner, hwnd, || !state.borrow().done, |_| false);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        DestroyWindow(hwnd);
    }
}

const LABEL_W: i32 = 130;

/// Height of the title row, the rows, the lists and the reason.
fn content_height(dc: HDC, st: &State, width: i32) -> i32 {
    let f = theme::shared();
    let vw = width - theme::s(LABEL_W) - theme::s(40);
    let mut h = theme::s(20) + theme::s(34); // title row
    if let Some(r) = &st.view.reason {
        h += theme::measure(dc, r, f.body, Some(width - theme::s(40))).1 + theme::s(14);
    }
    for (_, v) in &st.view.rows {
        h += theme::measure(dc, v, f.body, Some(vw)).1.max(theme::s(20)) + theme::s(6);
    }
    for list in lists(st) {
        let hh = if list.0 == st.features && !st.view.blocking_features.is_empty() {
            feature_words(dc, st, vw).1
        } else {
            theme::measure(dc, &list.1, f.body, Some(vw)).1.max(theme::s(20))
        };
        h += hh + theme::s(6);
    }
    if st.view.has_red() {
        h += theme::measure(dc, &st.note, f.semi, Some(width - theme::s(40))).1 + theme::s(16);
    }
    h
}

/// The features as words, each with whether it prevents writing, placed
/// left to right (wrapping) in a width: (word, x, y, red) and the height.
fn feature_words(dc: HDC, st: &State, width: i32) -> (Vec<(String, i32, i32, bool)>, i32) {
    let f = theme::shared();
    let line = theme::measure(dc, "Ag", f.body, None).1.max(theme::s(20));
    let all: Vec<&String> = st.view.features.iter().chain(&st.view.unknown_features).collect();
    let (mut x, mut y) = (0, 0);
    let mut out = Vec::new();
    for (i, name) in all.iter().enumerate() {
        let text = if i + 1 < all.len() { format!("{name}, ") } else { name.to_string() };
        let bad = st.view.blocking_features.contains(name);
        let w = theme::measure(dc, &text, if bad { f.semi } else { f.body }, None).0;
        if x > 0 && x + w > width {
            x = 0;
            y += line;
        }
        out.push((text, x, y, bad));
        x += w;
    }
    (out, y + line)
}

/// The feature and warning lists as (label, text) rows.
fn lists(st: &State) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let all: Vec<&str> = st.view.features.iter().chain(&st.view.unknown_features).map(String::as_str).collect();
    if !all.is_empty() {
        out.push((st.features.clone(), all.join(", ")));
    }

    out
}

fn paint(hwnd: HWND, state: &RefCell<State>) {
    shell::paint_page(hwnd, |dc, g, pal, f, rc| {
        let mut st = state.borrow_mut();
        let pad = theme::s(20);
        let mut y = pad;
        // Title row: the mode pill on the right.
        let shape = if st.view.writable { Shape::Warn } else { Shape::Locked };
        let pill = draw::badge(dc, &g, &pal, shape, &st.mode, rc.right - pad, y + theme::s(14));
        theme::text(
            dc,
            &st.title,
            &RECT { left: pad, top: y, right: rc.right - pad - pill - theme::s(10), bottom: y + theme::s(28) },
            f.name,
            pal.ink,
            0,
        );
        y += theme::s(34);
        if let Some(r) = &st.view.reason {
            let width = rc.right - 2 * pad;
            let hh = theme::measure(dc, r, f.body, Some(width)).1;
            theme::paragraph(dc, r, &RECT { left: pad, top: y, right: rc.right - pad, bottom: y + hh }, f.body, pal.dim);
            y += hh + theme::s(14);
        }
        let vx = pad + theme::s(LABEL_W);
        let vw = rc.right - pad - vx;
        let red = pal.tone(Shape::Err).1;
        let mut rows: Vec<(String, String)> = st.view.rows.clone();
        let list_start = rows.len();
        rows.extend(lists(&st));
        for (i, (k, v)) in rows.iter().enumerate() {
            let is_red = st.view.red_rows.contains(&i);
            let ink = if is_red { red } else { pal.ink };
            let words = if i >= list_start && *k == st.features && !st.view.blocking_features.is_empty() {
                Some(feature_words(dc, &st, vw))
            } else {
                None
            };
            let hh = match &words {
                Some((_, h)) => *h,
                None => theme::measure(dc, v, f.body, Some(vw)).1.max(theme::s(20)),
            };
            theme::text(
                dc,
                k,
                &RECT { left: pad, top: y, right: vx - theme::s(8), bottom: y + theme::s(20) },
                if is_red { f.semi } else { f.body },
                if is_red { red } else { pal.dim },
                0,
            );
            if let Some((ws, _)) = &words {
                for (t, dx, dy, bad) in ws {
                    let r = RECT { left: vx + dx, top: y + dy, right: rc.right - pad, bottom: y + dy + theme::s(20) };
                    theme::text(dc, t, &r, if *bad { f.semi } else { f.body }, if *bad { red } else { pal.ink }, 0);
                }
            } else {
                theme::paragraph(dc, v, &RECT { left: vx, top: y, right: rc.right - pad, bottom: y + hh }, if is_red { f.semi } else { f.body }, ink);
            }
            y += hh + theme::s(6);
        }
        // The note that explains the red.
        if st.view.has_red() {
            let hh = theme::measure(dc, &st.note, f.semi, Some(rc.right - 2 * pad)).1;
            let top = (rc.bottom - theme::s(48) - theme::s(12) - hh).max(y);
            theme::paragraph(dc, &st.note, &RECT { left: pad, top, right: rc.right - pad, bottom: top + hh }, f.semi, red);
        }
        // Buttons: Copy and Close, right-aligned.
        let n = st.labels.len() as i32;
        let (bw, gap) = (theme::s(110), theme::s(8));
        let mut rects = Vec::new();
        for (i, label) in st.labels.iter().enumerate() {
            let left = rc.right - theme::s(16) - (n - i as i32) * (bw + gap) + gap;
            let r = RECT { left, top: rc.bottom - theme::s(48), right: left + bw, bottom: rc.bottom - theme::s(14) };
            let shown = if i == 0 && st.copied { format!("✓ {label}") } else { label.clone() };
            let kind = if i == 1 { theme::Kind::Primary } else { theme::Kind::Secondary };
            theme::button(
                dc,
                &g,
                &pal,
                &f,
                &r,
                &shown,
                kind,
                theme::BtnState { hot: st.hot == Some(i), focus: st.focus == i, enabled: true },
            );
            rects.push(r);
        }
        st.rects = rects;
    });
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<State>;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    let state = &*ptr;
    let press = |i: usize| {
        if i == 0 {
            let text = state.borrow().text.clone();
            copy_to_clipboard(hwnd, &text);
            state.borrow_mut().copied = true;
            InvalidateRect(hwnd, std::ptr::null(), 0);
        } else {
            state.borrow_mut().done = true;
        }
    };
    let button_at = |lp: LPARAM| {
        let (x, y) = xy(lp);
        state.borrow().rects.iter().position(|r| inside(r, x, y))
    };
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint(hwnd, state);
            0
        }
        WM_CLOSE => {
            state.borrow_mut().done = true;
            0
        }
        WM_KEYDOWN => {
            theme::note_input(msg, wp);
            match wp as u16 {
                0x1B => state.borrow_mut().done = true, // Esc
                0x0D | 0x20 => {
                    let f = state.borrow().focus;
                    press(f);
                }
                // Tab and the arrows; Shift+Tab, Left and Up go back.
                0x09 | 0x25..=0x28 => {
                    let back = if wp as u16 == 0x09 {
                        GetKeyState(0x10 /* VK_SHIFT */) < 0
                    } else {
                        matches!(wp as u16, 0x25 | 0x26)
                    };
                    let mut st = state.borrow_mut();
                    let n = st.labels.len();
                    st.focus = (st.focus + if back { n - 1 } else { 1 }) % n;
                    drop(st);
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
                // Ctrl+C copies, as in any text window.
                0x43 if GetKeyState(0x11 /* VK_CONTROL */) < 0 => press(0),
                _ => {}
            }
            0
        }
        WM_LBUTTONDOWN => {
            theme::note_input(msg, wp);
            if let Some(i) = button_at(lp) {
                press(i);
            }
            0
        }
        WM_MOUSEMOVE => {
            let h = button_at(lp);
            if state.borrow().hot != h {
                state.borrow_mut().hot = h;
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
