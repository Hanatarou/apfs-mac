//! The pages that are not the Explorer: Settings (Appearance, Language,
//! Behavior) drawn as cards of the design (title strip, one row per control,
//! switches and segmented controls), and Help and About as scrollable text
//! pages. One child window paints whichever page is current, with a vertical
//! scroll.
use crate::appwin;
use crate::draw;
use crate::shell;
use crate::theme::{self, Gfx, Pal};
use core::cell::{Cell, RefCell};
use core::ptr::null_mut;
use rawfscore::{APP_NAME, APP_VERSION};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{SetScrollInfo, WM_MOUSELEAVE};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{SetFocus, TRACKMOUSEEVENT, TrackMouseEvent};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::util::w;

pub const CLASS: &str = "RawFSManagerPages";

#[derive(Default)]
struct Layout {
    scroll: i32,
    total_h: i32,
}

thread_local! {
    static L: RefCell<Layout> = RefCell::new(Layout::default());
    static TRACKING: Cell<bool> = const { Cell::new(false) };
    /// The links of the About page, in page coordinates.
    static LINKS: RefCell<Vec<(RECT, String)>> = const { RefCell::new(Vec::new()) };
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Plain,
    Warn,
    Link,
}

/// The About text line by line: the risk warning stands alone (painted in
/// bold red) and every address on its own line (a link).
fn about_lines(lang: &rawfscore::lang::Lang) -> Vec<(String, Kind)> {
    let body = lang.tr("dialog.about_body");
    let warn = lang.tr("dialog.about_warn");
    let mut parts = body.splitn(3, "\n\n");
    let (p1, p2, rest) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    );
    let text = format!(
        "{p1}\n\n{p2}\n{warn}\n\n{rest}\n{}",
        lang.tr("dialog.ai_notice")
    );
    text.split('\n')
        .map(|l| {
            let kind = if l.starts_with("https://") {
                Kind::Link
            } else if l == warn {
                Kind::Warn
            } else {
                Kind::Plain
            };
            (l.to_string(), kind)
        })
        .collect()
}

fn about_font(f: &theme::Fonts, kind: Kind) -> HFONT {
    if kind == Kind::Warn { f.bold } else { f.lead }
}

/// Height of the About text at `width`.
fn about_height(hdc: HDC, f: &theme::Fonts, lang: &rawfscore::lang::Lang, width: i32) -> i32 {
    let blank = theme::measure(hdc, "A", f.lead, None).1;
    about_lines(lang)
        .iter()
        .map(|(t, k)| {
            if t.is_empty() {
                blank
            } else {
                theme::measure(hdc, t, about_font(f, *k), Some(width)).1
            }
        })
        .sum()
}

/// Paints the About text from `top`; the links are remembered (page
/// coordinates, `off` is the scroll).
fn draw_about(
    dc: HDC,
    f: &theme::Fonts,
    pal: &Pal,
    lang: &rawfscore::lang::Lang,
    left: i32,
    top: i32,
    width: i32,
    off: i32,
) {
    let blank = theme::measure(dc, "A", f.lead, None).1;
    let red = pal.tone(draw::Shape::Err).1;
    let mut links = Vec::new();
    let mut y = top;
    for (t, kind) in about_lines(lang) {
        if t.is_empty() {
            y += blank;
            continue;
        }
        let font = about_font(f, kind);
        let (tw, th) = theme::measure(dc, &t, font, Some(width));
        let r = RECT {
            left,
            top: y,
            right: left + width,
            bottom: y + th,
        };
        let color = match kind {
            Kind::Plain => pal.ink,
            Kind::Warn => red,
            Kind::Link => pal.accent,
        };
        theme::paragraph(dc, &t, &r, font, color);
        if kind == Kind::Link {
            let line = RECT {
                left,
                top: y + th - theme::s(3),
                right: left + tw,
                bottom: y + th - theme::s(3) + theme::s(1).max(1),
            };
            theme::fill(dc, &line, pal.accent);
            links.push((
                RECT {
                    left,
                    top: y + off,
                    right: left + tw,
                    bottom: y + th + off,
                },
                t.clone(),
            ));
        }
        y += th;
    }
    LINKS.with(|l| *l.borrow_mut() = links);
}

/// The address under the point (page coordinates), if any.
fn link_at(x: i32, y_page: i32) -> Option<String> {
    LINKS.with(|l| {
        l.borrow()
            .iter()
            .find(|(r, _)| x >= r.left && x < r.right && y_page >= r.top && y_page < r.bottom)
            .map(|(_, u)| u.clone())
    })
}

fn open_link(url: &str) {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let (verb, target) = (w("open"), w(url));
    // SAFETY: NUL-terminated strings that live through the call.
    unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        );
    }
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

/// The centered column every page is drawn in: (left, width).
fn column(w: i32) -> (i32, i32) {
    let cw = (w - theme::s(16)).min(theme::s(680)).max(theme::s(200));
    (((w - cw) / 2).max(0), cw)
}

/// Space above the text of the About page (icon, name and version).
const ABOUT_HEAD: i32 = 96;

/// Lays the page out for this width and returns the total height; the hits
/// are stored (unscrolled page coordinates) for the clicks.
fn layout_page(hdc: HDC, w: i32) -> Layout {
    let f = theme::shared();
    let mut l = Layout::default();
    let page = appwin::cur_page();
    let (_, card_w) = column(w);
    let mut y = theme::s(0);
    match page {
        appwin::HELP_PAGE | appwin::ABOUT_PAGE => {
            // Help / About: the height of the text decides the scroll.
            let width = card_w - theme::s(40);
            let th = appwin::with_app(|app| {
                if page == appwin::ABOUT_PAGE {
                    about_height(hdc, &f, &app.lang, width)
                } else {
                    theme::measure(hdc, &page_text(&app.lang), f.lead, Some(width)).1
                }
            });
            let head = if page == appwin::ABOUT_PAGE { theme::s(ABOUT_HEAD) } else { 0 };
            y += theme::s(4) + theme::s(20) + head + th + theme::s(40);
        }
        _ => {}
    }
    l.total_h = y;
    l
}

/// The text of the Help page.
fn page_text(lang: &rawfscore::lang::Lang) -> String {
    lang.tr("how.body")
}

fn set_scroll(hwnd: HWND, total_h: i32) {
    unsafe {
        let mut rc = RECT::default();
        GetClientRect(hwnd, &mut rc);
        let view = rc.bottom;
        let max_off = (total_h - view).max(0);
        L.with(|l| {
            let mut l = l.borrow_mut();
            l.scroll = l.scroll.clamp(0, max_off);
        });
        let off = L.with(|l| l.borrow().scroll);
        let mut si: SCROLLINFO = core::mem::zeroed();
        si.cbSize = size_of::<SCROLLINFO>() as u32;
        si.fMask = 0x17; // hide the bar when not needed
        si.nMin = 0;
        si.nMax = total_h.max(1);
        si.nPage = view as u32;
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

        let page = appwin::cur_page();
        let l = layout_page(dc, rc.right);
        set_scroll(hwnd, l.total_h);
        let off = scroll();
        let save_scroll = SaveDC(dc);
        IntersectClipRect(dc, 0, 0, rc.right, rc.bottom);
        appwin::with_app(|app| {
            match page {
                appwin::HELP_PAGE | appwin::ABOUT_PAGE => {
                    // Help and About: one card with the text, centered.
                    let (x0, cw) = column(rc.right);
                    let card = RECT {
                        left: x0,
                        top: theme::s(4) - off,
                        right: x0 + cw,
                        bottom: l.total_h - theme::s(8) - off,
                    };
                    g.round(&card, theme::s(10), Some(pal.card), Some(pal.line));
                    let left = card.left + theme::s(20);
                    let right = card.right - theme::s(20);
                    let mut top = card.top + theme::s(20);
                    if page == appwin::ABOUT_PAGE {
                        // The 256 px image of the icon, reduced with a smooth filter
                        // (the system would pick the 48 px one and stretch it).
                        let icon = LoadImageW(
                            GetModuleHandleW(std::ptr::null()),
                            1 as windows_sys::core::PCWSTR,
                            1, /* IMAGE_ICON */
                            256,
                            256,
                            0,
                        );
                        if !icon.is_null() {
                            let big = CreateCompatibleDC(dc);
                            let bmp = CreateCompatibleBitmap(dc, 256, 256);
                            let old_bmp = SelectObject(big, bmp);
                            theme::fill(
                                big,
                                &RECT {
                                    left: 0,
                                    top: 0,
                                    right: 256,
                                    bottom: 256,
                                },
                                pal.card,
                            );
                            DrawIconEx(
                                big,
                                0,
                                0,
                                icon as HICON,
                                256,
                                256,
                                0,
                                null_mut(),
                                3, /* DI_NORMAL */
                            );
                            SetStretchBltMode(dc, 4 /* HALFTONE */);
                            SetBrushOrgEx(dc, 0, 0, null_mut());
                            StretchBlt(
                                dc,
                                left,
                                top,
                                theme::s(64),
                                theme::s(64),
                                big,
                                0,
                                0,
                                256,
                                256,
                                SRCCOPY,
                            );
                            SelectObject(big, old_bmp);
                            DeleteObject(bmp);
                            DeleteDC(big);
                            DestroyIcon(icon as HICON);
                        }
                        let name = RECT {
                            left: left + theme::s(80),
                            top: top + theme::s(2),
                            right,
                            bottom: top + theme::s(38),
                        };
                        theme::text(dc, APP_NAME, &name, f.title, pal.ink, 0);
                        let version = RECT {
                            left: name.left,
                            top: name.bottom,
                            right,
                            bottom: name.bottom + theme::s(24),
                        };
                        theme::text(dc, &format!("v{APP_VERSION}"), &version, f.body, pal.dim, 0);
                        top += theme::s(ABOUT_HEAD);
                    }
                    if page == appwin::ABOUT_PAGE {
                        draw_about(dc, &f, &pal, &app.lang, left, top, right - left, off);
                    } else {
                        let text = page_text(&app.lang);
                        let pr = RECT {
                            left,
                            top,
                            right,
                            bottom: rc.bottom.max(top),
                        };
                        theme::paragraph(dc, &text, &pr, f.lead, pal.ink);
                    }
                }
                _ => {}
            }
        });
        RestoreDC(dc, save_scroll);
                });
    }
}

/// The scroll offset (page coordinates = client + scroll).
fn scroll() -> i32 {
    L.with(|l| l.borrow().scroll)
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint(hwnd);
            0
        }
        WM_SIZE => {
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_VSCROLL => {
            let mut si: SCROLLINFO = core::mem::zeroed();
            si.cbSize = size_of::<SCROLLINFO>() as u32;
            si.fMask = 0x1F;
            GetScrollInfo(hwnd, 1, &mut si);
            let cur = scroll();
            let next = match (wp & 0xffff) as i32 {
                0 => cur - theme::s(40),
                1 => cur + theme::s(40),
                2 => cur - theme::s(300),
                3 => cur + theme::s(300),
                4 | 5 => si.nTrackPos,
                6 => 0,
                7 => si.nMax,
                _ => cur,
            };
            let max_off = (si.nMax - si.nPage as i32).max(0);
            let next = next.clamp(0, max_off);
            L.with(|l| l.borrow_mut().scroll = next);
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_MOUSEWHEEL => {
            let d = ((wp >> 16) as i16 as i32) * theme::s(60) / 120;
            L.with(|l| {
                let mut l = l.borrow_mut();
                l.scroll = (l.scroll - d).max(0);
            });
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_LBUTTONDOWN => {
            SetFocus(hwnd);
            let (x, y) = crate::util::xy(lp);
            let y_page = y + scroll();
            if let Some(url) = link_at(x, y_page) {
                open_link(&url);
                return 0;
            }
            0
        }
        WM_MOUSEMOVE => {
            let (x, y) = crate::util::xy(lp);
            theme::tips_hover(hwnd, x, y);
            if !TRACKING.with(Cell::get) {
                let mut t = TRACKMOUSEEVENT {
                    cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: 2,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                TrackMouseEvent(&mut t);
                TRACKING.with(|c| c.set(true));
            }
            0
        }
        WM_SETCURSOR => {
            let mut p = windows_sys::Win32::Foundation::POINT { x: 0, y: 0 };
            GetCursorPos(&mut p);
            ScreenToClient(hwnd, &mut p);
            if (lp & 0xffff) as u32 == 1 /* HTCLIENT */ && link_at(p.x, p.y + scroll()).is_some() {
                SetCursor(LoadCursorW(null_mut(), 32649 as windows_sys::core::PCWSTR)); // IDC_HAND
                return 1;
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_MOUSELEAVE => {
            TRACKING.with(|c| c.set(false));
            theme::tips_hide();
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
