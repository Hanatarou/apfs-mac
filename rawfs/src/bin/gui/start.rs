//! The start page (no volume open): the volumes that can be opened, the drop
//! area for images and the administrator notice.
use crate::appwin;
use crate::shell;
use crate::theme::{self, Gfx, Pal};
use crate::util::{inside, xy};
use core::cell::{Cell, RefCell};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{HDC, InvalidateRect};
use windows_sys::Win32::UI::Controls::{SetScrollInfo, ShowScrollBar};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

pub const CLASS: &str = "RawFSManagerStart";

#[derive(Clone)]
enum Hit {
    Open(String, usize),
    Choose,
    Elevate,
}

thread_local! {
    static HITS: RefCell<Vec<(RECT, Hit)>> = const { RefCell::new(Vec::new()) };
    static SCROLL: Cell<i32> = const { Cell::new(0) };
    static CONTENT: Cell<i32> = const { Cell::new(0) };
    /// What the scroll bar was last given (height of the content, of the view, position).
    static BAR: Cell<(i32, i32, i32)> = const { Cell::new((-1, -1, -1)) };
}

pub fn register() {
    shell::register_class(CLASS, Some(proc));
}

struct Row {
    label: String,
    /// Set when the row cannot be opened: why.
    note: Option<String>,
    path: String,
    partition: usize,
    removable: bool,
}

/// The rows: the partitions of a source with several of them, or the volumes
/// of the disks.
fn rows() -> (Option<String>, Vec<Row>, bool) {
    appwin::with_app(|app| {
        let with_fs: Vec<_> = app
            .parts
            .iter()
            .filter(|p| {
                p.fs_guess
                    .as_deref()
                    .is_some_and(rawfscore::app::is_linux_fs)
            })
            .collect();
        if with_fs.len() > 1 {
            let head = format!("{} {}", app.lang.tr("ui.partitions_of"), app.source_path);
            let rows = with_fs
                .iter()
                .map(|p| Row {
                    label: format!(
                        "#{} · {} · {} {}",
                        p.index,
                        p.fs_guess.clone().unwrap_or_default(),
                        rawfscore::fs_core::human_bytes(p.size_bytes),
                        p.name
                    ),
                    note: None,
                    path: app.source_path.clone(),
                    partition: p.index,
                    removable: false,
                })
                .collect();
            return (Some(head), rows, app.needs_admin);
        }
        let rows = app
            .volumes
            .iter()
            .map(|v| Row {
                label: appwin::volume_label(app, v),
                note: v.fs.is_none().then(|| appwin::volume_note(app, v)),
                path: v.path.clone(),
                partition: v.partition,
                removable: v.removable,
            })
            .collect();
        (None, rows, app.needs_admin)
    })
}

/// A dashed outline.
fn dashed(dc: HDC, r: &RECT, color: u32) {
    let (dash, step, t) = (theme::s(6), theme::s(10).max(2), theme::s(1).max(1));
    let mut x = r.left;
    while x < r.right {
        let right = (x + dash).min(r.right);
        for top in [r.top, r.bottom - t] {
            let seg = RECT {
                left: x,
                top,
                right,
                bottom: top + t,
            };
            theme::fill(dc, &seg, color);
        }
        x += step;
    }
    let mut y = r.top;
    while y < r.bottom {
        let bottom = (y + dash).min(r.bottom);
        for left in [r.left, r.right - t] {
            let seg = RECT {
                left,
                top: y,
                right: left + t,
                bottom,
            };
            theme::fill(dc, &seg, color);
        }
        y += step;
    }
}

/// The scroll bar of the window: shown when the volumes do not fit, with
/// the position of the content.
fn sync_scroll(hwnd: HWND) {
    unsafe {
        let mut rc = RECT::default();
        GetClientRect(hwnd, &mut rc);
        let now = (CONTENT.with(Cell::get), rc.bottom, SCROLL.with(Cell::get));
        if BAR.with(|b| b.replace(now)) == now {
            return;
        }
        let mut si: SCROLLINFO = core::mem::zeroed();
        si.cbSize = size_of::<SCROLLINFO>() as u32;
        si.fMask = 0x7; // SIF_RANGE | SIF_PAGE | SIF_POS
        si.nMin = 0;
        si.nMax = now.0.max(1);
        si.nPage = now.1.max(1) as u32;
        si.nPos = now.2;
        SetScrollInfo(hwnd, 1 /* SB_VERT */, &si, 1);
        ShowScrollBar(hwnd, 1, (now.0 > now.1) as i32);
    }
}

fn paint(hwnd: HWND) {
    let (head, rows, needs_admin) = rows();
    let admin_note = needs_admin || !crate::util::is_elevated();
    shell::paint_buffered(hwnd, |dc, rc| {
        HITS.with(|h| h.borrow_mut().clear());
        let pal = Pal::get();
        let f = theme::shared();
        let g = Gfx::new(dc);
        let x0 = theme::s(8);
        let x1 = rc.right - theme::s(8);
        let r = |left, top, right, bottom| RECT {
            left,
            top,
            right,
            bottom,
        };
        let scroll = SCROLL.with(Cell::get);
        let mut y = theme::s(8) - scroll;
        if let Some(h) = &head {
            let hr = r(x0, y, x1, y + theme::s(28));
            theme::text_path(dc, h, &hr, f.semi, pal.ink);
            y += theme::s(32);
        }
        // One card, one line per volume.
        let row_h = theme::s(40);
        let lines = rows.len().max(1) as i32;
        let card = r(x0, y, x1, y + lines * row_h);
        g.round(&card, theme::s(8), Some(pal.card), Some(pal.line));
        if rows.is_empty() {
            theme::text(dc, &appwin::tr("ui.no_disks"), &card, f.lead, pal.dim, 1);
        }
        let open = appwin::tr("ui.open");
        for (i, row) in rows.iter().enumerate() {
            let top = y + i as i32 * row_h;
            let rr = r(x0, top, x1, top + row_h);
            if i > 0 {
                let line = r(x0 + theme::s(12), top, x1 - theme::s(12), top + 1);
                theme::fill(dc, &line, pal.line);
            }
            let ink = if row.note.is_some() { pal.dim } else { pal.ink };
            let icon = if row.removable { 0xE88Eu16 } else { 0xEDA2 };
            let ir = r(x0 + theme::s(12), top, x0 + theme::s(36), rr.bottom);
            theme::text(
                dc,
                &String::from_utf16_lossy(&[icon]),
                &ir,
                f.icon_s,
                pal.dim,
                0,
            );
            let side = x1 - theme::s(220);
            let lr = r(ir.right + theme::s(6), top, side, rr.bottom);
            theme::text(dc, &row.label, &lr, f.lead, ink, 0);
            let or = r(side, top, x1 - theme::s(14), rr.bottom);
            match &row.note {
                Some(note) => {
                    let shape = if *note == appwin::tr("ui.unreadable") {
                        crate::draw::Shape::Warn
                    } else {
                        crate::draw::Shape::Info
                    };
                    let cy = (top + rr.bottom) / 2;
                    crate::draw::badge(dc, &g, &pal, shape, note, or.right, cy);
                }
                None => {
                    theme::text(dc, &open, &or, f.semi, pal.accent, 2);
                    HITS.with(|h| {
                        h.borrow_mut()
                            .push((rr, Hit::Open(row.path.clone(), row.partition)))
                    });
                }
            }
        }
        y += lines * row_h + theme::s(8);
        // The drop area takes what is left of the window.
        let note_h = if admin_note { theme::s(68) } else { 0 };
        let drop_h = (rc.bottom - theme::s(8) - note_h - y).max(theme::s(80));
        let drop = r(x0, y, x1, y + drop_h);
        dashed(dc, &drop, pal.btn_line);
        let mid = y + drop_h / 2;
        let a = r(x0, mid - theme::s(26), x1, mid);
        theme::text(dc, &appwin::tr("ui.drop"), &a, f.lead, pal.dim, 1);
        let b = r(x0, mid, x1, mid + theme::s(26));
        theme::text(dc, &appwin::tr("ui.choose"), &b, f.semi, pal.accent, 1);
        HITS.with(|h| h.borrow_mut().push((drop, Hit::Choose)));
        y += drop_h + theme::s(8);
        if admin_note {
            let tone = pal.tone(crate::draw::Shape::Warn);
            let note = r(x0, y, x1, y + theme::s(60));
            g.round(&note, theme::s(6), Some(tone.0), None);
            let t = r(
                x0 + theme::s(12),
                y + theme::s(6),
                x1 - theme::s(12),
                y + theme::s(30),
            );
            theme::text(dc, &appwin::tr("ui.need_admin"), &t, f.body, tone.1, 0);
            let l = r(
                x0 + theme::s(12),
                y + theme::s(30),
                x1 - theme::s(12),
                y + theme::s(54),
            );
            theme::text(dc, &appwin::tr("ui.restart_admin"), &l, f.semi, tone.1, 0);
            HITS.with(|h| h.borrow_mut().push((note, Hit::Elevate)));
            y += theme::s(68);
        }
        CONTENT.with(|c| c.set(y + scroll));
    });
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint(hwnd);
            sync_scroll(hwnd);
            0
        }
        WM_VSCROLL => {
            let mut si: SCROLLINFO = core::mem::zeroed();
            si.cbSize = size_of::<SCROLLINFO>() as u32;
            si.fMask = 0x1F;
            GetScrollInfo(hwnd, 1, &mut si);
            let (page, line) = (si.nPage as i32, theme::s(40));
            let at = match (wp & 0xffff) as i32 {
                0 => si.nPos - line,   // SB_LINEUP
                1 => si.nPos + line,   // SB_LINEDOWN
                2 => si.nPos - page,   // SB_PAGEUP
                3 => si.nPos + page,   // SB_PAGEDOWN
                4 | 5 => si.nTrackPos, // the thumb
                6 => 0,                // SB_TOP
                7 => si.nMax,          // SB_BOTTOM
                _ => si.nPos,
            };
            SCROLL.with(|c| c.set(at.clamp(0, (si.nMax - page).max(0))));
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_MOUSEMOVE => {
            let (x, y) = xy(lp);
            theme::tips_hover(hwnd, x, y);
            0
        }
        WM_MOUSEWHEEL => {
            let d = ((wp >> 16) as i16 as i32) * theme::s(60) / 120;
            let mut rc = RECT::default();
            GetClientRect(hwnd, &mut rc);
            let max = (CONTENT.with(Cell::get) - rc.bottom).max(0);
            SCROLL.with(|s| s.set((s.get() - d).clamp(0, max)));
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_SIZE => {
            SCROLL.with(|s| s.set(0));
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_LBUTTONDOWN => {
            SetFocus(hwnd);
            let (x, y) = xy(lp);
            let hit = HITS.with(|h| {
                h.borrow()
                    .iter()
                    .find(|(r, _)| inside(r, x, y))
                    .map(|(_, hit)| hit.clone())
            });
            match hit {
                Some(Hit::Open(path, partition)) => appwin::select_volume(path, partition),
                Some(Hit::Choose) => appwin::do_command(appwin::CMD_OPEN_IMAGE),
                Some(Hit::Elevate) => appwin::do_command(appwin::CMD_ELEVATE),
                None => {}
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
