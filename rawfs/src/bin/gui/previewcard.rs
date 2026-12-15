//! The preview card: the content of the selected file (text, or the first
//! hex bytes of a binary), monospace, with a vertical scroll.
use crate::appwin;
use crate::shell;
use crate::theme::{self, Gfx, Pal};
use core::cell::Cell;
use core::ptr::null_mut;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::SetScrollInfo;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::util::w;

pub const CLASS: &str = "RawFSManagerPreview";

thread_local! {
    static OFF: Cell<i32> = const { Cell::new(0) };
    static HEAD: Cell<i32> = const { Cell::new(0) };
    /// The entry last painted: another one starts at the top.
    static SHOWN: Cell<Option<usize>> = const { Cell::new(None) };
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

/// (line height, line count, wrapped text) of the preview body.
fn body_metrics(hdc: HDC, w: i32) -> (i32, usize, String) {
    appwin::with_app(|app| {
        let font = theme::shared().mono;
        let (lh, _) = theme::measure(hdc, "Ag", font, None);
        // A message is drawn apart, as one paragraph.
        let wrapped = if app.preview_note {
            String::new()
        } else {
            theme::wrap_lines(hdc, font, &app.preview, w)
        };
        let n = wrapped.lines().count() + 1;
        (lh.max(theme::s(16)), n, wrapped)
    })
}

fn set_scroll(hwnd: HWND, total_h: i32, view_h: i32) {
    unsafe {
        let max_off = (total_h - view_h).max(0);
        let off = OFF.with(|c| c.get()).clamp(0, max_off);
        OFF.with(|c| c.set(off));
        let mut si: SCROLLINFO = core::mem::zeroed();
        si.cbSize = size_of::<SCROLLINFO>() as u32;
        si.fMask = 0x17; // hide the bar when not needed
        si.nMin = 0;
        si.nMax = total_h.max(1);
        si.nPage = view_h as u32;
        si.nPos = off;
        SetScrollInfo(hwnd, 1, &si, 1);
    }
}

fn paint(hwnd: HWND) {
    unsafe {
        shell::paint_buffered(hwnd, |dc, rc| {
        let pal = Pal::get();
        let f = theme::shared();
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
        HEAD.with(|c| c.set(head_b));
        let (lh, n, text) = body_metrics(dc, card.right - card.left - theme::s(28));
        let selected = appwin::with_app(|app| app.selected);
        if SHOWN.with(|c| c.replace(selected)) != selected {
            OFF.with(|c| c.set(0));
        }
        let view_h = card.bottom - head_b - theme::s(8);
        // Outside the state lock: showing or hiding the bar sends messages.
        set_scroll(hwnd, n as i32 * lh, view_h);
        appwin::with_app(|app| {
            theme::text(
                dc,
                &app.lang.tr("label.preview"),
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
            let off = OFF.with(|c| c.get());
            // Clip to the body area and draw the visible lines.
            let save = SaveDC(dc);
            IntersectClipRect(
                dc,
                card.left + theme::s(4),
                head_b + 1,
                card.right - theme::s(4),
                card.bottom - theme::s(2),
            );
            let mut v: Vec<u16> = Vec::new();
            let mut y = head_b + theme::s(4) - off;
            for line in text.lines() {
                // A blank line is never handed to GDI: the buffer of an
                // empty Vec is not a readable address.
                if !line.is_empty() && y >= head_b - lh && y <= card.bottom {
                    v.clear();
                    v.extend(line.encode_utf16());
                    SelectObject(dc, f.mono);
                    SetTextColor(dc, theme::rgb(pal.ink));
                    let mut r = RECT {
                        left: card.left + theme::s(10),
                        top: y,
                        right: card.right - theme::s(10),
                        bottom: y + lh + theme::s(4),
                    };
                    DrawTextW(dc, v.as_ptr(), v.len() as i32, &mut r, 0x20 | 0x800); // SINGLELINE|NOPREFIX
                }
                y += lh;
            }
            RestoreDC(dc, save);
            if app.preview_note {
                theme::paragraph(
                    dc,
                    &app.preview,
                    &RECT {
                        left: card.left + theme::s(14),
                        top: head_b + theme::s(8),
                        right: card.right - theme::s(14),
                        bottom: card.bottom - theme::s(8),
                    },
                    f.body,
                    pal.dim,
                );
            }
            if app.preview.is_empty() && app.target.is_some() && app.selected.is_none() {
                theme::text(
                    dc,
                    &app.lang.tr("label.preview_hint"),
                    &RECT {
                        left: card.left + theme::s(14),
                        top: head_b + theme::s(8),
                        right: card.right - theme::s(14),
                        bottom: head_b + theme::s(28),
                    },
                    f.body,
                    pal.dim,
                    0,
                );
            }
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
        WM_SIZE => {
            OFF.with(|c| c.set(0));
            InvalidateRect(hwnd, std::ptr::null(), 0);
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
            let cur = OFF.with(|c| c.get());
            let next = match (wp & 0xffff) as i32 {
                0 => cur - theme::s(16),
                1 => cur + theme::s(16),
                2 => cur - theme::s(200),
                3 => cur + theme::s(200),
                4 | 5 => si.nTrackPos,
                6 => 0,
                7 => si.nMax,
                _ => cur,
            };
            let max_off = (si.nMax - si.nPage as i32).max(0);
            let next = next.clamp(0, max_off);
            OFF.with(|c| c.set(next));
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_MOUSEWHEEL => {
            let d = ((wp >> 16) as i16 as i32) * theme::s(36) / 120;
            OFF.with(|c| c.set((c.get() - d).max(0)));
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
