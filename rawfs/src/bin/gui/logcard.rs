//! The log card: the operation log of the program, one line per entry with
//! the status shape (ok / error / info) before it. Newest at the bottom,
//! scrolled there by default.
use crate::appwin;
use crate::shell;
use crate::theme::{self, Gfx, Pal};
use core::cell::RefCell;
use core::ptr::null_mut;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::SetScrollInfo;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::util::w;

pub const CLASS: &str = "RawFSManagerLog";

#[derive(Default)]
struct St {
    off: i32,
    line_h: i32,
    count: usize,
}

thread_local! {
    static ST: RefCell<St> = RefCell::new(St::default());
}

pub fn register() {
    shell::register_class(CLASS, Some(proc));
}

pub fn create(parent: HWND, id: i32) -> HWND {
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = w(CLASS);
        CreateWindowExW(
            0,
            cls.as_ptr(),
            std::ptr::null(),
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_VSCROLL,
            0,
            0,
            10,
            10,
            parent,
            id as HMENU,
            hinst,
            null_mut(),
        )
    }
}

fn shape_of(k: rawfscore::app::LogKind) -> crate::draw::Shape {
    match k {
        rawfscore::app::LogKind::Ok => crate::draw::Shape::Ok,
        rawfscore::app::LogKind::Err => crate::draw::Shape::Err,
        rawfscore::app::LogKind::Info => crate::draw::Shape::Info,
    }
}

fn paint(hwnd: HWND) {
    unsafe {
        shell::paint_buffered(hwnd, |dc, rc| {
        let pal = Pal::get();
        let g = Gfx::new(dc);

        let card = RECT {
            left: 0,
            top: 0,
            right: rc.right - theme::s(4),
            bottom: rc.bottom - theme::s(4),
        };
        g.round(&card, theme::s(10), Some(pal.card), Some(pal.line));
        let head_b = card.top + theme::s(34);
        theme::head_strip(dc, &pal, &card, theme::s(10), head_b);
        theme::cached(|f| {
            appwin::with_app(|app| {
                theme::text(
                    dc,
                    &app.lang.tr("label.log"),
                    &RECT {
                        left: card.left + theme::s(14),
                        top: card.top,
                        right: card.right - theme::s(14),
                        bottom: head_b,
                    },
                    f.semi,
                    pal.ink,
                    0,
                );
                let line_h = theme::s(24);
                let n = app.log.len();
                let view_h = card.bottom - head_b - theme::s(6);
                let total = n as i32 * line_h;
                let max_off = (total - view_h).max(0);
                ST.with(|st| {
                    let mut st = st.borrow_mut();
                    st.line_h = line_h;
                    st.count = n;
                    // Follow the tail while the user is at (or near) it.
                    if st.off >= max_off - line_h * 2 {
                        st.off = max_off;
                    }
                    st.off = st.off.clamp(0, max_off);
                });
                let off = ST.with(|st| st.borrow().off);
                let mut si: SCROLLINFO = core::mem::zeroed();
                si.cbSize = size_of::<SCROLLINFO>() as u32;
                si.fMask = 0x17; // hide the bar when not needed
                si.nMin = 0;
                si.nMax = total.max(1);
                si.nPage = view_h as u32;
                si.nPos = off;
                SetScrollInfo(hwnd, 1, &si, 1);
                let icon = line_h * 14 / 24;
                let save = SaveDC(dc);
                IntersectClipRect(
                    dc,
                    card.left + 1,
                    head_b + 1,
                    card.right - 1,
                    card.bottom - 1,
                );
                for (i, (kind, msg)) in app.log.iter().enumerate() {
                    let y = head_b + theme::s(2) + i as i32 * line_h - off;
                    if y + line_h < head_b || y > card.bottom {
                        continue;
                    }
                    let sh = shape_of(*kind);
                    crate::draw::shape(
                        dc,
                        sh,
                        card.left + theme::s(12),
                        y + (line_h - icon) / 2,
                        icon,
                    );
                    let ink = match kind {
                        rawfscore::app::LogKind::Ok => pal.tone(crate::draw::Shape::Ok).1,
                        rawfscore::app::LogKind::Err => pal.tone(crate::draw::Shape::Err).1,
                        rawfscore::app::LogKind::Info => pal.dim,
                    };
                    theme::text_path(
                        dc,
                        &app.lang.shown(msg),
                        &RECT {
                            left: card.left + theme::s(12) + icon + theme::s(8),
                            top: y,
                            right: card.right - theme::s(12),
                            bottom: y + line_h,
                        },
                        f.body,
                        ink,
                    );
                }
                RestoreDC(dc, save);
            });
        });
                });
    }
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint(hwnd);
            0
        }
        WM_MOUSEMOVE => {
            let (x, y) = crate::util::xy(lp);
            theme::tips_hover(hwnd, x, y);
            0
        }
        WM_VSCROLL => {
            let mut si: SCROLLINFO = core::mem::zeroed();
            si.cbSize = size_of::<SCROLLINFO>() as u32;
            si.fMask = 0x1F;
            GetScrollInfo(hwnd, 1, &mut si);
            let cur = ST.with(|st| st.borrow().off);
            let next = match (wp & 0xffff) as i32 {
                0 => cur - theme::s(24),
                1 => cur + theme::s(24),
                2 => cur - theme::s(200),
                3 => cur + theme::s(200),
                4 | 5 => si.nTrackPos,
                6 => 0,
                7 => si.nMax,
                _ => cur,
            };
            let max_off = (si.nMax - si.nPage as i32).max(0);
            let next = next.clamp(0, max_off);
            ST.with(|st| st.borrow_mut().off = next);
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_MOUSEWHEEL => {
            let d = ((wp >> 16) as i16 as i32) * theme::s(48) / 120;
            ST.with(|st| {
                let mut st = st.borrow_mut();
                st.off = (st.off - d).max(0);
            });
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
