//! Message boxes in the program's own form (the system MessageBox ignores the
//! theme): the status shape, the text, and OK or Yes/No.
use crate::appwin;
use crate::draw::{self, Shape};
use crate::shell;
use crate::theme;
use crate::util::{inside, w, xy, POPUP_CAPTION};
use core::cell::RefCell;
use core::ptr::null_mut;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyState};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const CLASS: &str = "RawFSManagerMessage";

struct State {
    shape: Shape,
    text: String,
    /// Caption of every button: OK, or Yes and No.
    labels: Vec<String>,
    rects: Vec<RECT>,
    focus: usize,
    hot: Option<usize>,
    answer: Option<bool>,
}

/// A message with a single OK button.
pub fn info(shape: Shape, text: &str) {
    if show(shape, text, vec![appwin::tr("ui.ok")]).is_none() {
        crate::util::msgbox(text, 0x30 /* MB_ICONWARNING */);
    }
}

/// A warning with Yes and No; No is the default.
pub fn confirm(text: &str) -> bool {
    let labels = vec![appwin::tr("ui.yes"), appwin::tr("ui.no")];
    show(Shape::Warn, text, labels).unwrap_or(false)
}

/// Runs the box until it is answered; `None` when it could not be created.
fn show(shape: Shape, text: &str, labels: Vec<String>) -> Option<bool> {
    theme::tips_hide();
    let state = Box::new(RefCell::new(State {
        shape,
        text: text.to_string(),
        focus: labels.len() - 1,
        rects: Vec::new(),
        labels,
        hot: None,
        answer: None,
    }));
    // SAFETY: the window only reads `state` while it is alive: the pointer is
    // cleared and the window destroyed before this function returns.
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = w(CLASS);
        shell::ensure_class(CLASS, Some(proc));
        let owner = appwin::main_hwnd();
        // WS_POPUP | WS_CAPTION | WS_SYSMENU
        let hwnd = CreateWindowExW(
            0, // a normal caption: icon and thin close button
            cls.as_ptr(),
            w(rawfscore::APP_NAME).as_ptr(),
            POPUP_CAPTION,
            0,
            0,
            theme::s(480),
            theme::s(200),
            owner,
            null_mut(),
            hinst,
            null_mut(),
        );
        if hwnd.is_null() {
            return None;
        }
        SetWindowLongPtrW(
            hwnd,
            GWLP_USERDATA,
            &*state as *const RefCell<State> as isize,
        );

        // The height follows the wrapped text.
        let wd = theme::s(480);
        let dc = GetDC(hwnd);
        let th = theme::measure(dc, text, theme::shared().lead, Some(wd - theme::s(82))).1;
        ReleaseDC(hwnd, dc);
        let ht = theme::s(20) + th.max(theme::s(28)) + theme::s(20) + theme::s(48);

        shell::place_centered(hwnd, owner, wd, ht);
        shell::run_modal(hwnd, owner, hwnd, || state.borrow().answer.is_none(), |_| false);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        DestroyWindow(hwnd);
    }
    let answer = state.borrow().answer;
    Some(answer.unwrap_or(false))
}

fn paint(hwnd: HWND, state: &RefCell<State>) {
    shell::paint_page(hwnd, |dc, g, pal, f, rc| {
        let mut st = state.borrow_mut();
        draw::shape(dc, st.shape, theme::s(20), theme::s(20), theme::s(28));
        let tr = RECT {
            left: theme::s(62),
            top: theme::s(22),
            right: rc.right - theme::s(20),
            bottom: rc.bottom - theme::s(56),
        };
        theme::paragraph(dc, &st.text, &tr, f.lead, pal.ink);
        // The buttons, right-aligned, the first one leftmost.
        let n = st.labels.len() as i32;
        let (bw, gap) = (theme::s(110), theme::s(8));
        let mut rects = Vec::new();
        for (i, label) in st.labels.iter().enumerate() {
            let left = rc.right - theme::s(16) - (n - i as i32) * (bw + gap) + gap;
            let r = RECT {
                left,
                top: rc.bottom - theme::s(48),
                right: left + bw,
                bottom: rc.bottom - theme::s(14),
            };
            let kind = if i == 0 {
                theme::Kind::Primary
            } else {
                theme::Kind::Secondary
            };
            theme::button(
                dc,
                &g,
                &pal,
                &f,
                &r,
                label,
                kind,
                theme::BtnState {
                    hot: st.hot == Some(i),
                    focus: st.focus == i,
                    enabled: true,
                },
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
    // The button that answers `true` is the first one (OK or Yes).
    let answer = |i: usize| state.borrow_mut().answer = Some(i == 0);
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
            state.borrow_mut().answer = Some(false);
            0
        }
        WM_KEYDOWN => {
            theme::note_input(msg, wp);
            match wp as u16 {
                0x1B => state.borrow_mut().answer = Some(false), // Esc
                0x0D | 0x20 => {
                    let f = state.borrow().focus;
                    answer(f);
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
                _ => {}
            }
            0
        }
        WM_LBUTTONDOWN => {
            theme::note_input(msg, wp);
            if let Some(i) = button_at(lp) {
                answer(i);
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
