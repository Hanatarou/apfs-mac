//! The file table of the volume: the design's clean table (a header row with
//! the column captions, then one row per entry, drawn by hand — a cell never
//! wraps at a space). Columns: Name, Size, Type, Permissions, Inode.
//! Selection, keyboard (arrows, Enter opens a folder, Del deletes),
//! column-click sorting, hover and the empty state live here.
use crate::appwin;
use crate::shell;
use crate::theme::{self, Gfx, Pal};
use core::cell::{Cell, RefCell};
use core::ptr::null_mut;
use rawfscore::fs_core::human_bytes;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{SetScrollInfo, WM_MOUSELEAVE};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetDoubleClickTime, GetFocus};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{SetFocus, TRACKMOUSEEVENT, TrackMouseEvent};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::util::w;
use std::collections::BTreeSet;

thread_local! {
    /// Rows selected together (Ctrl/Shift+click), by name, in one folder.
    static MARKS: RefCell<(String, BTreeSet<String>)> = RefCell::new(Default::default());
    /// Where the left button went down on a row (a drag may start there) and
    /// whether releasing it without dragging must drop the other rows.
    static PRESS: Cell<Option<(i32, i32, bool)>> = const { Cell::new(None) };
    /// The name of the only selected row that was clicked again (a slow
    /// double click starts the rename when the double-click time passes).
    static SLOW: RefCell<Option<String>> = const { RefCell::new(None) };
    /// Where the button went up on that row, while the timer runs.
    static SLOW_AT: Cell<Option<(i32, i32)>> = const { Cell::new(None) };
}

/// Timer of the slow double click.
const SLOW_TIMER: usize = 0x5C1;

/// True when no row is marked, or only the row `name`.
fn marks_are_only(set: &BTreeSet<String>, name: Option<&str>) -> bool {
    set.is_empty() || (set.len() == 1 && name.is_some_and(|n| set.contains(n)))
}

/// Forgets a click that could still become a rename.
fn slow_cancel(hwnd: HWND) {
    SLOW.with(|s| *s.borrow_mut() = None);
    if SLOW_AT.with(Cell::take).is_some() {
        unsafe { KillTimer(hwnd, SLOW_TIMER) };
    }
}

/// The names marked in the folder on screen (empty: only the focused row).
fn marks() -> BTreeSet<String> {
    let cur = appwin::with_app(|app| app.current_path());
    MARKS.with(|m| {
        let mut m = m.borrow_mut();
        if m.0 != cur {
            m.1.clear(); // marks do not survive leaving the folder
            m.0 = cur;
        }
        m.1.clone()
    })
}

/// The names marked in the folder on screen (empty: only the focused row).
pub fn marked_names() -> Vec<String> {
    marks().into_iter().collect()
}

fn set_marks(names: BTreeSet<String>) {
    let cur = appwin::with_app(|app| app.current_path());
    MARKS.with(|m| *m.borrow_mut() = (cur, names));
}

/// A left click on row `idx`, with the keyboard modifiers of `wp`.
fn click(idx: usize, x: i32, y: i32, wp: WPARAM) {
    let (shift, ctrl) = (wp & 0x4 != 0, wp & 0x8 != 0); // MK_SHIFT, MK_CONTROL
    let mut set = marks();
    let (name, anchor, all) = appwin::with_app(|app| {
        let all: Vec<String> = app.entries.iter().map(|e| e.name.clone()).collect();
        (
            all[idx].clone(),
            app.selected.filter(|&a| a < all.len()),
            all,
        )
    });
    let mut collapse = false;
    if shift && anchor.is_some() {
        let a = anchor.unwrap_or(idx);
        set = all[a.min(idx)..=a.max(idx)].iter().cloned().collect();
    } else if ctrl {
        if set.is_empty() {
            set.extend(anchor.map(|a| all[a].clone()));
        }
        if !set.remove(&name) {
            set.insert(name);
        }
    } else if set.contains(&name) {
        collapse = true; // may be the start of a drag of all of them
    } else {
        set.clear();
    }
    set_marks(set);
    PRESS.with(|p| p.set(Some((x, y, collapse))));
}

/// What a drag from the pressed row carries.
fn dragged() -> Vec<String> {
    let set = marks();
    appwin::with_app(|app| {
        let focus = app.selected.and_then(|i| app.entries.get(i));
        match focus {
            Some(e) if set.is_empty() || !set.contains(&e.name) => vec![e.name.clone()],
            _ => set.into_iter().collect(),
        }
    })
}

pub const CLASS: &str = "RawFSManagerFiles";

const COLS: [&str; 4] = [
    "column.name",
    "column.size",
    "column.contents",
    "column.permissions",
];
/// Relative widths (96-dpi points) of the columns.
const COL_W: [i32; 4] = [420, 130, 240, 180];

#[derive(Default)]
struct St {
    /// Scroll offset in row heights.
    off: i32,
    row: i32,
    cols: Vec<RECT>,
    total_w: i32,
    header: RECT,
    hot_row: Option<usize>,
}

thread_local! {
    static ST: RefCell<St> = RefCell::new(St::default());
    static TRACKING: Cell<bool> = const { Cell::new(false) };
}

pub fn register() {
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = w(CLASS);
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS,
            lpfnWndProc: Some(proc),
            hInstance: hinst,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            lpszClassName: cls.as_ptr(),
            ..Default::default()
        };
        RegisterClassExW(&wc);
    }
}

pub fn create(parent: HWND, id: i32) -> HWND {
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = w(CLASS);
        CreateWindowExW(
            0,
            cls.as_ptr(),
            std::ptr::null(),
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_TABSTOP | WS_VSCROLL,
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

fn redraw(hwnd: HWND) {
    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
}

/// Row height in pixels: roomy like the design (32 px).
fn row_height() -> i32 {
    theme::s(32)
}

/// Measures the columns for a client width and stores them.
fn measure_cols(hwnd: HWND) {
    let mut rc = RECT::default();
    unsafe { GetClientRect(hwnd, &mut rc) };
    // The client area already excludes a visible scroll bar.
    let w = rc.right.max(theme::s(100));
    let total: i32 = COL_W.iter().sum();
    let scale = w as f64 / (total as f64);
    let mut x = 0;
    let mut cols = Vec::with_capacity(COL_W.len());
    for (i, cw) in COL_W.iter().enumerate() {
        let wd = if i == COL_W.len() - 1 {
            w - x // the last column takes what is left
        } else {
            (*cw as f64 * scale).round() as i32
        };
        cols.push(RECT {
            left: x,
            top: 0,
            right: x + wd,
            bottom: theme::s(30),
        });
        x += wd;
    }
    ST.with(|st| {
        let mut st = st.borrow_mut();
        st.cols = cols;
        st.total_w = w;
        st.header = RECT {
            left: 0,
            top: 0,
            right: w,
            bottom: theme::s(30),
        };
        st.row = row_height();
    });
}

fn set_scroll(hwnd: HWND) {
    unsafe {
        let (rows, view_h) = {
            let mut rc = RECT::default();
            GetClientRect(hwnd, &mut rc);
            (
                appwin::with_app(|app| app.entries.len()),
                rc.bottom - ST.with(|st| st.borrow().header.bottom),
            )
        };
        let rh = row_height();
        let max_off = (rows as i32 * rh - view_h).max(0);
        let off = ST.with(|st| {
            let mut st = st.borrow_mut();
            st.off = st.off.clamp(0, max_off);
            st.off
        });
        let mut si: SCROLLINFO = core::mem::zeroed();
        si.cbSize = size_of::<SCROLLINFO>() as u32;
        si.fMask = 0x17; // hide the bar when not needed
        si.nMin = 0;
        si.nMax = (rows as i32 * rh).max(1);
        si.nPage = view_h as u32;
        si.nPos = off;
        SetScrollInfo(hwnd, 1 /* SB_VERT */, &si, 1);
    }
}

fn scroll_to(hwnd: HWND, delta: i32) {
    unsafe {
        let mut si: SCROLLINFO = core::mem::zeroed();
        si.cbSize = size_of::<SCROLLINFO>() as u32;
        si.fMask = 0x1F;
        GetScrollInfo(hwnd, 1, &mut si);
        let mut off = si.nPos + delta;
        let max_off = (si.nMax - (si.nPage.max(1) as i32)).max(0);
        off = off.clamp(0, max_off);
        ST.with(|st| st.borrow_mut().off = off);
        si.fMask = 0x4; // SIF_POS
        si.nPos = off;
        SetScrollInfo(hwnd, 1, &si, 1);
        redraw(hwnd);
    }
}

fn ensure_visible(hwnd: HWND, row: usize) {
    let rh = row_height();
    let mut rc = RECT::default();
    unsafe { GetClientRect(hwnd, &mut rc) };
    let view = rc.bottom - theme::s(30);
    ST.with(|st| {
        let mut st = st.borrow_mut();
        let top = row as i32 * rh;
        if top < st.off {
            st.off = top;
        } else if top + rh > st.off + view {
            st.off = top + rh - view;
        }
    });
    set_scroll(hwnd);
    redraw(hwnd);
}

/// What the rows are drawn against: the surface, the look and the geometry.
struct Surface<'a> {
    dc: HDC,
    g: &'a Gfx,
    pal: &'a Pal,
    f: &'a theme::Fonts,
    cols: &'a [RECT],
    header: RECT,
    total_w: i32,
    rh: i32,
}

impl Surface<'_> {
    /// The band a row's highlight covers.
    fn band(&self, top: i32, bottom: i32, inset: i32) -> RECT {
        RECT {
            left: theme::s(inset),
            top,
            right: self.total_w - theme::s(inset),
            bottom,
        }
    }

    /// The selection or hover background of a row.
    fn row_background(&self, row_r: &RECT, is_sel: bool, focus: bool, hot: bool) {
        let (g, pal) = (self.g, self.pal);
        if is_sel {
            let band = self.band(row_r.top, row_r.bottom, 2);
            g.round(
                &band,
                theme::s(6),
                Some(if pal.hc { pal.sel } else { pal.accent_tint }),
                None,
            );
            theme::edge_bar(self.dc, pal, &band, theme::s(6));
            if focus {
                let ring = RECT {
                    left: theme::s(3),
                    top: row_r.top + 1,
                    right: self.total_w - theme::s(3),
                    bottom: row_r.bottom - 1,
                };
                g.round(&ring, theme::s(5), None, Some(pal.accent));
            }
        } else if hot {
            g.round(
                &self.band(row_r.top, row_r.bottom, 2),
                theme::s(6),
                Some(pal.card),
                None,
            );
        }
    }

    /// The type glyph and the name.
    fn row_name(&self, e: &rawfscore::fs_core::Entry, row_r: &RECT, is_sel: bool) {
        let (g, pal) = (self.g, self.pal);
        let glyph_c = if is_sel { pal.accent } else { pal.dim };
        let folder_c = if pal.hc {
            glyph_c
        } else if theme::dark() {
            0xF2C14E
        } else {
            0xD99A1E
        };
        let (gx, gy, gs) = (
            self.cols[0].left + theme::s(10),
            row_r.top + (self.rh - theme::s(16)) / 2,
            theme::s(16),
        );
        if e.is_dir {
            g.folder(gx, gy, gs, folder_c);
        } else if e.is_symlink {
            g.symlink(gx, gy, gs, glyph_c);
        } else {
            g.file(gx, gy, gs, glyph_c);
        }
        theme::text(
            self.dc,
            &e.name,
            &RECT {
                left: self.cols[0].left + theme::s(34),
                top: row_r.top,
                right: self.cols[0].right - theme::s(10),
                bottom: row_r.bottom,
            },
            self.f.lead,
            if is_sel { pal.accent } else { pal.ink },
            0,
        );
    }

    /// The size, contents and mode cells of a row.
    fn row_cells(&self, app: &rawfscore::app::App, e: &rawfscore::fs_core::Entry, row_r: &RECT) {
        // A folder shows what it holds once it is counted.
        let (size, contents) = if e.is_dir {
            let path = rawfscore::app::join_path(&app.current_path(), &e.name);
            match crate::dirstat::get(&path) {
                Some(st) => {
                    let min = if st.partial { "≥ " } else { "" };
                    (
                        format!("{min}{}", human_bytes(st.bytes)),
                        format!(
                            "{min}{} {} · {} {}",
                            st.files,
                            app.lang.tr("ui.files_word"),
                            st.dirs,
                            app.lang.tr("ui.folders_word")
                        ),
                    )
                }
                None => ("…".to_string(), String::new()),
            }
        } else {
            (human_bytes(e.size), String::new())
        };
        let marks = e.marks_str();
        let modes = if marks.is_empty() {
            e.mode_str()
        } else {
            format!("{}  {marks}", e.mode_str())
        };
        for (i, c) in [size, contents, modes].iter().enumerate() {
            if c.is_empty() {
                continue;
            }
            theme::text(
                self.dc,
                c,
                &RECT {
                    left: self.cols[i + 1].left + theme::s(10),
                    top: row_r.top,
                    right: self.cols[i + 1].right - theme::s(10),
                    bottom: row_r.bottom,
                },
                self.f.body,
                self.pal.dim,
                2, // DT_RIGHT
            );
        }
    }

    /// The header row, painted after the rows and over a solid strip:
    /// scrolled rows pass under it.
    fn header_row(&self, app: &rawfscore::app::App) {
        let (dc, g, pal, header) = (self.dc, self.g, self.pal, &self.header);
        theme::tips_drop_above(header.bottom);
        theme::fill(dc, header, pal.bg);
        g.round(
            &RECT {
                left: 0,
                top: header.top,
                right: self.total_w,
                bottom: header.bottom - theme::s(2),
            },
            theme::s(6),
            Some(pal.bg),
            None,
        );
        for (i, key) in COLS.iter().enumerate() {
            let label = app.lang.tr(key);
            let align = if i == 0 { 0 } else { 2 }; // name left, the rest right
            theme::text(
                dc,
                &label,
                &RECT {
                    left: self.cols[i].left + theme::s(10),
                    top: header.top,
                    right: self.cols[i].right - theme::s(10),
                    bottom: header.bottom,
                },
                self.f.small,
                pal.dim,
                align,
            );
        }
        theme::fill(
            dc,
            &RECT {
                left: 0,
                top: header.bottom - 1,
                right: self.total_w,
                bottom: header.bottom,
            },
            pal.line,
        );
    }

    /// The empty state.
    fn empty_state(&self, app: &rawfscore::app::App, rc: &RECT) {
        let msg = if app.target.is_none() {
            app.lang.tr("parts.fs_closed")
        } else {
            app.lang.tr("label.folder_empty")
        };
        let top = self.header.bottom + (rc.bottom - self.header.bottom - theme::s(30)) / 2;
        let er = RECT {
            left: 0,
            top,
            right: self.total_w,
            bottom: top + theme::s(30),
        };
        theme::text(self.dc, &msg, &er, self.f.lead, self.pal.dim, 0x1);
    }
}

fn paint(hwnd: HWND) {
    unsafe {
        shell::paint_buffered(hwnd, |dc, rc| {
            let pal = Pal::get();
            let f = theme::shared();
            let g = Gfx::new(dc);

            measure_cols(hwnd);
            // The entries may have changed since the last resize.
            set_scroll(hwnd);
            let (cols, header, total_w, off, hot_row) = ST.with(|st| {
                let st = st.borrow();
                (st.cols.clone(), st.header, st.total_w, st.off, st.hot_row)
            });
            let rh = row_height();
            let focus = GetFocus() == hwnd;
            let marked = marks();
            let surf = Surface {
                dc,
                g: &g,
                pal: &pal,
                f: &f,
                cols: &cols,
                header,
                total_w,
                rh,
            };
            appwin::with_app(|app| {
                let from = (off.max(0) / rh) as usize;
                let visible = ((rc.bottom - header.bottom) / rh) as usize + 1;
                let n = app.entries.len();
                for idx in from..(from + visible + 1).min(n) {
                    let e = &app.entries[idx];
                    let y = header.bottom + (idx as i32 * rh) - off;
                    if y > rc.bottom || y + rh < header.bottom {
                        continue;
                    }
                    let row_r = RECT {
                        left: 0,
                        top: y,
                        right: total_w,
                        bottom: y + rh,
                    };
                    let is_sel = if marked.is_empty() {
                        app.selected == Some(idx)
                    } else {
                        marked.contains(&e.name)
                    };
                    surf.row_background(&row_r, is_sel, focus, hot_row == Some(idx));
                    surf.row_name(e, &row_r, is_sel);
                    surf.row_cells(app, e, &row_r);
                }
                surf.header_row(app);
                if n == 0 {
                    surf.empty_state(app, &rc);
                }
            });
        });
    }
}

fn row_at(x: i32, y: i32) -> Option<usize> {
    let (off, header, total_w) = ST.with(|st| {
        let st = st.borrow();
        (st.off, st.header.bottom, st.total_w)
    });
    if y < header {
        return None; // the column titles, not a row hidden under them
    }
    let rel = y - header + off;
    if rel < 0 || x < 0 || x > total_w {
        return None;
    }
    Some((rel / row_height()) as usize)
}

/// A drag from another program is over the window at the screen point: the
/// folder row under it (highlighted when `accept`; the drop goes into it) and
/// the list scrolls when the point is near its top or bottom edge.
pub fn drop_hover(sx: i32, sy: i32, accept: bool) -> Option<String> {
    let hwnd = appwin::files_hwnd();
    if hwnd.is_null() {
        return None;
    }
    let mut pt = POINT { x: sx, y: sy };
    let mut rc = RECT::default();
    // SAFETY: plain calls on the window of the list.
    let shown = unsafe {
        ScreenToClient(hwnd, &mut pt);
        GetClientRect(hwnd, &mut rc);
        IsWindowVisible(hwnd) != 0
    };
    let inside = shown && pt.x >= 0 && pt.y >= 0 && pt.x < rc.right && pt.y < rc.bottom;
    if inside && accept {
        let header = ST.with(|st| st.borrow().header.bottom);
        let edge = theme::s(14);
        if pt.y >= header && pt.y < header + edge {
            scroll_to(hwnd, -theme::s(10));
        } else if pt.y > rc.bottom - edge {
            scroll_to(hwnd, theme::s(10));
        }
    }
    let hit = if inside {
        row_at(pt.x, pt.y).and_then(|i| {
            appwin::with_app(|app| {
                let e = app.entries.get(i)?;
                (e.is_dir && !e.is_symlink).then(|| (i, e.name.clone()))
            })
        })
    } else {
        None
    };
    let row = hit.as_ref().filter(|_| accept).map(|h| h.0);
    if ST.with(|st| st.borrow().hot_row) != row {
        ST.with(|st| st.borrow_mut().hot_row = row);
        redraw(hwnd);
    }
    hit.map(|h| h.1)
}

/// The drag left the window or ended: no row stays highlighted.
pub fn drop_end() {
    let hwnd = appwin::files_hwnd();
    if !hwnd.is_null() && ST.with(|st| st.borrow_mut().hot_row.take()).is_some() {
        redraw(hwnd);
    }
}

/// A folder opens; a file is edited in place (in write mode).
fn open_or_edit(hwnd: HWND, idx: usize) {
    let is_file = appwin::with_app(|app| {
        let is_dir = app.entries.get(idx).is_some_and(|e| e.is_dir);
        if is_dir {
            app.open_entry(idx);
        }
        !is_dir
    });
    if is_file {
        appwin::do_command(appwin::CMD_EDIT);
    }
    after_nav(hwnd);
}

/// What follows a change of folder: the scroll bar, the list, the status
/// line and the other views.
fn after_nav(hwnd: HWND) {
    set_scroll(hwnd);
    redraw(hwnd);
    appwin::status_refresh();
    appwin::refresh_views();
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint(hwnd);
            0
        }
        WM_SIZE => {
            set_scroll(hwnd);
            redraw(hwnd);
            0
        }
        WM_SETFOCUS | WM_KILLFOCUS => {
            slow_cancel(hwnd);
            redraw(hwnd);
            0
        }
        WM_GETDLGCODE => 2 | 1, // want arrows and chars
        WM_VSCROLL => {
            let code = wp & 0xffff;
            let mut si: SCROLLINFO = core::mem::zeroed();
            si.cbSize = size_of::<SCROLLINFO>() as u32;
            si.fMask = 0x1F;
            GetScrollInfo(hwnd, 1, &mut si);
            let page = si.nPage as i32;
            match code as i32 {
                0 => scroll_to(hwnd, -row_height()),              // SB_LINEUP
                1 => scroll_to(hwnd, row_height()),               // SB_LINEDOWN
                2 => scroll_to(hwnd, -page),                      // SB_PAGEUP
                3 => scroll_to(hwnd, page),                       // SB_PAGEDOWN
                4 | 5 => scroll_to(hwnd, si.nTrackPos - si.nPos), // thumb
                6 => scroll_to(hwnd, -si.nPos),                   // SB_TOP
                7 => scroll_to(hwnd, si.nMax),                    // SB_BOTTOM
                _ => {}
            }
            0
        }
        WM_MOUSEWHEEL => {
            slow_cancel(hwnd);
            let delta = ((wp >> 16) as i16 as i32) * row_height() / 120 * 3;
            scroll_to(hwnd, -delta);
            0
        }
        WM_LBUTTONDOWN => {
            let had_focus = GetFocus() == hwnd;
            SetFocus(hwnd);
            let (x, y) = crate::util::xy(lp);
            PRESS.with(|p| p.set(None));
            slow_cancel(hwnd);
            if let Some(idx) = row_at(x, y) {
                let n = appwin::with_app(|app| app.entries.len());
                if idx < n {
                    // A plain click on the only selected row of a list that
                    // had the focus may become a rename.
                    if had_focus && wp & 0xC == 0 {
                        let set = marks();
                        let alone = appwin::with_app(|app| {
                            (app.selected == Some(idx)).then(|| app.entries[idx].name.clone())
                        });
                        if let Some(name) = alone.filter(|n| marks_are_only(&set, Some(n))) {
                            SLOW.with(|s| *s.borrow_mut() = Some(name));
                        }
                    }
                    click(idx, x, y, wp);
                    appwin::with_app(|app| app.select(idx));
                    appwin::send_job(appwin::Job::Preview(idx));
                    ensure_visible(hwnd, idx);
                    redraw(hwnd);
                    appwin::status_refresh();
                    crate::dragout::prelist(&dragged());
                }
            }
            0
        }
        0x0202 /* WM_LBUTTONUP */ => {
            let pressed = PRESS.with(Cell::take);
            if let Some((_, _, true)) = pressed {
                set_marks(BTreeSet::new());
                redraw(hwnd);
            }
            // Released on the row without a drag: wait for the double-click
            // time; a second click, a move or a key cancels the rename.
            if pressed.is_some() && SLOW.with(|s| s.borrow().is_some()) {
                let at = crate::util::xy(lp);
                SLOW_AT.with(|c| c.set(Some(at)));
                SetTimer(hwnd, SLOW_TIMER, GetDoubleClickTime(), None);
            } else {
                slow_cancel(hwnd);
            }
            0
        }
        WM_TIMER if wp == SLOW_TIMER => {
            let name = SLOW.with(|s| s.borrow_mut().take());
            slow_cancel(hwnd);
            let still = appwin::with_app(|app| {
                app.selected_name() == name && marks_are_only(&marks(), name.as_deref())
            });
            if still && name.is_some() && !appwin::is_busy() && GetFocus() == hwnd {
                appwin::do_command(appwin::CMD_RENAME);
            }
            0
        }
        WM_RBUTTONDOWN => {
            slow_cancel(hwnd);
            // The menu acts on the selection: select what was clicked.
            SetFocus(hwnd);
            let (x, y) = crate::util::xy(lp);
            let hit = row_at(x, y)
            .filter(|&i| i < appwin::with_app(|app| app.entries.len()));
            if let Some(idx) = hit {
                let name = appwin::with_app(|app| app.entries[idx].name.clone());
                if !marks().contains(&name) {
                    set_marks(BTreeSet::new());
                }
                appwin::with_app(|app| app.select(idx));
                appwin::send_job(appwin::Job::Preview(idx));
                redraw(hwnd);
                appwin::status_refresh();
            }
            // Lets Windows go on to send WM_CONTEXTMENU.
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_LBUTTONDBLCLK => {
            slow_cancel(hwnd);
            let (x, y) = crate::util::xy(lp);
            if let Some(idx) = row_at(x, y) {
                open_or_edit(hwnd, idx);
            }
            0
        }
        WM_KEYDOWN => {
            slow_cancel(hwnd);
            let vk = wp as u16;
            match vk {
                0x26 /* VK_UP */ => move_sel(hwnd, -1),
                0x28 /* VK_DOWN */ => move_sel(hwnd, 1),
                0x24 /* VK_HOME */ => move_sel(hwnd, -1000000),
                0x23 /* VK_END */ => move_sel(hwnd, 1000000),
                0x0D /* VK_RETURN */ => {
                    if let Some(idx) = appwin::with_app(|app| app.selected) {
                        open_or_edit(hwnd, idx);
                    }
                }
                0x08 /* VK_BACK: one folder up */ => {
                    appwin::with_app(|app| app.go_up());
                    after_nav(hwnd);
                }
                0x2E /* VK_DELETE */ => appwin::do_command(appwin::CMD_DELETE),
                0x71 /* VK_F2 */ => appwin::do_command(appwin::CMD_RENAME),
                _ => {}
            }
            0
        }
        WM_CHAR if wp == 13 => 0, // Enter is handled in WM_KEYDOWN
        WM_CONTEXTMENU => {
            let (x, y) = crate::util::xy(lp);
            // The point comes in screen coordinates already. Keyboard-invoked
            // (both -1): use the pointer position.
            let (sx, sy) = if x == -1 && y == -1 {
                let mut pt = POINT { x: 0, y: 0 };
                GetCursorPos(&mut pt);
                (pt.x, pt.y)
            } else {
                (x, y)
            };
            appwin::show_file_context_menu(sx, sy);
            0
        }
        WM_MOUSEMOVE => {
            let (x, y) = crate::util::xy(lp);
            if let Some((sx, sy)) = SLOW_AT.with(Cell::get) {
                if (x - sx).abs() > theme::s(4) || (y - sy).abs() > theme::s(4) {
                    slow_cancel(hwnd);
                }
            }
            if let Some((px, py, _)) = PRESS.with(Cell::get) {
                if wp & 0x1 == 0 {
                    PRESS.with(|p| p.set(None)); // released outside the list
                } else if !appwin::is_busy()
                    && ((x - px).abs() > theme::s(5) || (y - py).abs() > theme::s(5))
                {
                    PRESS.with(|p| p.set(None));
                    slow_cancel(hwnd);
                    crate::dragout::start(hwnd, &dragged());
                    redraw(hwnd);
                    return 0;
                }
            }
            let h = row_at(x, y).filter(|&i| appwin::with_app(|app| i < app.entries.len()));
            if ST.with(|st| st.borrow().hot_row) != h {
                ST.with(|st| st.borrow_mut().hot_row = h);
                redraw(hwnd);
            }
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
        WM_MOUSELEAVE => {
            TRACKING.with(|c| c.set(false));
            ST.with(|st| st.borrow_mut().hot_row = None);
            theme::tips_hide();
            redraw(hwnd);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

fn move_sel(hwnd: HWND, delta: i32) {
    set_marks(BTreeSet::new());
    let n = appwin::with_app(|app| app.entries.len());
    if n == 0 {
        return;
    }
    let cur = appwin::with_app(|app| app.selected.unwrap_or(usize::MAX));
    let next = if cur == usize::MAX {
        0
    } else {
        (cur as i32 + delta).clamp(0, n as i32 - 1) as usize
    };
    appwin::with_app(|app| app.select(next));
    appwin::send_job(appwin::Job::Preview(next));
    ensure_visible(hwnd, next);
    redraw(hwnd);
    appwin::status_refresh();
}
