//! The header of the window. With a volume open: the volume selector, the
//! path and the mode, the actions, then the write-mode banner. Without one:
//! just the selector. On the settings and help pages: "Back" and the title.
use crate::appwin;
use crate::shell;
use crate::theme::{self, Gfx, Pal};
use crate::util::{inside, xy};
use core::cell::RefCell;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::UI::Controls::WM_MOUSELEAVE;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{TRACKMOUSEEVENT, TrackMouseEvent};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

pub const CLASS: &str = "RawFSManagerTop";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hit {
    Selector,
    OpenImage,
    Menu,
    Up,
    Crumb(usize),
    Mode,
    Dirty,
    Command(u16),
}

thread_local! {
    static HITS: RefCell<Vec<(RECT, Hit, bool)>> = const { RefCell::new(Vec::new()) };
    static HOT: RefCell<Option<Hit>> = const { RefCell::new(None) };
}

/// What the header shows, copied out of the state before drawing.
struct View {
    page: Option<String>,
    open: bool,
    volume: String,
    cwd: Vec<String>,
    writing: bool,
    allow_dirty: bool,
    has_selection: bool,
}

fn view() -> View {
    let page = appwin::cur_page();
    appwin::with_app(|app| View {
        page: (page != appwin::HOME_PAGE).then(|| app.lang.tr(appwin::PAGES[page])),
        open: app.target.is_some(),
        volume: appwin::volume_title(app),
        cwd: app.cwd.clone(),
        writing: app.can_write(),
        allow_dirty: app.allow_dirty,
        has_selection: app.selected.is_some(),
    })
}

/// Height for the current state.
pub fn height() -> i32 {
    let v = view();
    let mut h = theme::s(44);
    if v.page.is_none() {
        h += theme::s(34); // the switches
    }
    if v.page.is_none() && v.open {
        h += theme::s(38) + theme::s(40);
        if v.writing {
            h += theme::s(36);
        }
    }
    h
}

pub fn register() {
    shell::register_class(CLASS, Some(proc));
}

fn tr(key: &str) -> String {
    appwin::tr(key)
}

fn glyph(code: u16) -> String {
    String::from_utf16_lossy(&[code])
}

fn rect(left: i32, top: i32, right: i32, bottom: i32) -> RECT {
    RECT {
        left,
        top,
        right,
        bottom,
    }
}

/// An outlined control with an optional icon; returns nothing, records the hit.
#[allow(clippy::too_many_arguments)]
fn control(
    dc: HDC,
    g: &Gfx,
    pal: &Pal,
    r: RECT,
    icon: u16,
    label: &str,
    hit: Hit,
    enabled: bool,
    outlined: bool,
) {
    let f = theme::shared();
    let hot = enabled && HOT.with(|h| *h.borrow()) == Some(hit);
    if outlined || hot {
        g.round(
            &r,
            theme::s(6),
            Some(if hot { pal.btn_hot } else { pal.card }),
            Some(if outlined { pal.btn_line } else { pal.line }),
        );
    }
    let ink = if enabled { pal.ink } else { pal.btn_line };
    if label.is_empty() {
        theme::text(dc, &glyph(icon), &r, f.icon_s, ink, 1);
    } else {
        let ir = rect(r.left + theme::s(8), r.top, r.left + theme::s(28), r.bottom);
        theme::text(dc, &glyph(icon), &ir, f.icon_s, ink, 0);
        let tr = rect(ir.right, r.top, r.right - theme::s(4), r.bottom);
        theme::text(dc, label, &tr, f.body, ink, 0);
    }
    HITS.with(|h| h.borrow_mut().push((r, hit, enabled)));
}

fn paint(hwnd: HWND) {
    let v = view();
    shell::paint_buffered(hwnd, |dc, rc| {
        HITS.with(|h| h.borrow_mut().clear());
        let pal = Pal::get();
        let f = theme::shared();
        let g = Gfx::new(dc);
        let (x0, x1) = (theme::s(8), rc.right - theme::s(8));
        let ch = theme::s(32);
        let idle = !appwin::is_busy() && !appwin::is_working();
        let mut y = theme::s(6);
        if let Some(title) = &v.page {
            let back = rect(x0, y, x0 + theme::s(100), y + ch);
            let label = tr("ui.back");
            control(
                dc,
                &g,
                &pal,
                back,
                0xE72B,
                &label,
                Hit::Command(appwin::CMD_BACK),
                true,
                true,
            );
            let tr_r = rect(back.right + theme::s(14), y, x1, y + ch);
            theme::text(dc, title, &tr_r, f.h2, pal.ink, 0);
        } else {
            let menu_r = rect(x1 - theme::s(36), y, x1, y + ch);
            let img_r = rect(
                menu_r.left - theme::s(42),
                y,
                menu_r.left - theme::s(6),
                y + ch,
            );
            let sel = rect(x0, y, img_r.left - theme::s(6), y + ch);
            let free = !appwin::is_working();
            control(dc, &g, &pal, sel, 0xEDA2, "", Hit::Selector, free, true);
            // The selector: disk icon at the left, name, chevron at the right.
            g.round(&sel, theme::s(6), Some(pal.card), Some(pal.btn_line));
            let ir = rect(sel.left + theme::s(10), y, sel.left + theme::s(30), y + ch);
            theme::text(dc, &glyph(0xEDA2), &ir, f.icon_s, pal.ink, 0);
            let name = rect(ir.right + theme::s(4), y, sel.right - theme::s(30), y + ch);
            theme::text_path(dc, &v.volume, &name, f.lead, pal.ink);
            g.chevron(sel.right - theme::s(16), y + ch / 2, pal.dim);
            control(dc, &g, &pal, img_r, 0xE838, "", Hit::OpenImage, free, true);
            control(dc, &g, &pal, menu_r, 0xE712, "", Hit::Menu, true, true);
            y += theme::s(38);
            // The switches: writing (needs a volume) and dirty file systems.
            let switches = [
                ("ui.sw_write", Hit::Mode, v.writing, v.open && idle),
                ("ui.sw_dirty", Hit::Dirty, v.allow_dirty, free),
            ];
            let mut x = x0 + theme::s(4);
            for (key, hit, on, enabled) in switches {
                let cy = y + theme::s(14);
                let wd = theme::switch(&g, &pal, x, cy, on, enabled);
                let label = tr(key);
                let tw = theme::measure(dc, &label, f.body, None).0;
                let left = x + wd + theme::s(8);
                let lr = rect(left, y, left + tw + theme::s(4), y + theme::s(28));
                let ink = if enabled { pal.ink } else { pal.btn_line };
                theme::text(dc, &label, &lr, f.body, ink, 0);
                let hit_r = rect(x, y, lr.right, lr.bottom);
                HITS.with(|h| h.borrow_mut().push((hit_r, hit, enabled)));
                x = lr.right + theme::s(24);
            }
            y += theme::s(34);
            if v.open {
                // Path row: up and breadcrumb.
                let up = rect(x0, y, x0 + theme::s(32), y + ch);
                control(
                    dc,
                    &g,
                    &pal,
                    up,
                    0xE74A,
                    "",
                    Hit::Up,
                    !v.cwd.is_empty(),
                    false,
                );
                let bar = rect(up.right + theme::s(4), y, x1, y + ch);
                g.round(&bar, theme::s(6), Some(pal.card), Some(pal.line));
                crumbs(dc, &pal, &bar, &v.cwd);
                y += theme::s(38);
                // Actions.
                let write = v.writing && idle;
                let actions = [
                    (
                        appwin::CMD_EXTRACT,
                        0xE896,
                        "ui.extract",
                        v.has_selection && idle,
                    ),
                    (appwin::CMD_IMPORT, 0xE898, "ui.import", write),
                    (appwin::CMD_NEWFOLDER, 0xE8F4, "ui.folder", write),
                    (
                        appwin::CMD_DELETE,
                        0xE74D,
                        "ui.delete",
                        write && v.has_selection,
                    ),
                ];
                let mut x = x0;
                for (cmd, icon, key, enabled) in actions {
                    let label = tr(key);
                    let wd = theme::measure(dc, &label, f.body, None).0 + theme::s(40);
                    let r = rect(x, y + theme::s(2), x + wd, y + theme::s(2) + ch);
                    control(
                        dc,
                        &g,
                        &pal,
                        r,
                        icon,
                        &label,
                        Hit::Command(cmd),
                        enabled,
                        false,
                    );
                    x = r.right + theme::s(4);
                }
                y += theme::s(40);
                if v.writing {
                    let tone = pal.tone(crate::draw::Shape::Err);
                    let r = rect(x0, y, x1, y + theme::s(30));
                    g.round(&r, theme::s(6), Some(tone.0), Some(tone.1));
                    let back = tr("ui.back_read");
                    let bw = theme::measure(dc, &back, f.semi, None).0 + theme::s(20);
                    let br = rect(r.right - bw, r.top, r.right - theme::s(8), r.bottom);
                    let msg = format!("{} {}", tr("ui.write_banner"), v.volume);
                    let mr = rect(
                        r.left + theme::s(10),
                        r.top,
                        br.left - theme::s(8),
                        r.bottom,
                    );
                    theme::text(dc, &msg, &mr, f.body, tone.1, 0);
                    theme::text(dc, &back, &br, f.semi, tone.1, 2);
                    HITS.with(|h| h.borrow_mut().push((br, Hit::Mode, !appwin::is_working())));
                }
            }
        }
    });
}

/// "/ › home › docs", each part clickable; the first parts fold into "…"
/// when the path does not fit.
fn crumbs(dc: HDC, pal: &Pal, bar: &RECT, cwd: &[String]) {
    let f = theme::shared();
    let sep = theme::s(18);
    let mut parts: Vec<(usize, String)> = vec![(0, "/".to_string())];
    parts.extend(cwd.iter().enumerate().map(|(i, n)| (i + 1, n.clone())));
    let widths: Vec<i32> = parts
        .iter()
        .map(|(_, n)| theme::measure(dc, n, f.body, None).0 + theme::s(8))
        .collect();
    let room = bar.right - bar.left - theme::s(16);
    let mut first = 0;
    while first + 1 < parts.len()
        && widths[first..].iter().sum::<i32>() + sep * (parts.len() - first) as i32 > room
    {
        first += 1;
    }
    let mut x = bar.left + theme::s(8);
    if first > 0 {
        let r = rect(x, bar.top, x + sep, bar.bottom);
        theme::text(dc, "…", &r, f.body, pal.dim, 1);
        x += sep;
    }
    for (k, (depth, name)) in parts.iter().enumerate().skip(first) {
        if k > first || first > 0 {
            let r = rect(x, bar.top, x + sep, bar.bottom);
            theme::text(dc, "›", &r, f.body, pal.dim, 1);
            x += sep;
        }
        let right = (x + widths[k]).min(bar.right - theme::s(4));
        if right <= x {
            break;
        }
        let r = rect(x, bar.top, right, bar.bottom);
        let last = k + 1 == parts.len();
        theme::text(
            dc,
            name,
            &r,
            f.body,
            if last { pal.ink } else { pal.accent },
            1,
        );
        HITS.with(|h| h.borrow_mut().push((r, Hit::Crumb(*depth), true)));
        x = right;
    }
}

fn hit_at(x: i32, y: i32) -> Option<(RECT, Hit)> {
    HITS.with(|h| {
        h.borrow()
            .iter()
            .rev()
            .find(|(r, _, en)| *en && inside(r, x, y))
            .map(|(r, hit, _)| (*r, *hit))
    })
}

/// Screen point under a control, where its menu opens.
fn below(hwnd: HWND, r: &RECT) -> POINT {
    let mut p = POINT {
        x: r.left,
        y: r.bottom,
    };
    unsafe { ClientToScreen(hwnd, &mut p) };
    p
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint(hwnd);
            0
        }
        WM_LBUTTONDOWN => {
            let (x, y) = xy(lp);
            if let Some((r, hit)) = hit_at(x, y) {
                match hit {
                    Hit::Selector => {
                        let p = below(hwnd, &r);
                        appwin::pick_volume(p.x, p.y, r.right - r.left);
                    }
                    Hit::OpenImage => appwin::do_command(appwin::CMD_OPEN_IMAGE),
                    Hit::Menu => {
                        let p = below(hwnd, &r);
                        appwin::show_app_menu(p.x, p.y);
                    }
                    Hit::Up => appwin::navigate(|app| app.go_up()),
                    Hit::Crumb(d) => appwin::navigate(|app| app.navigate_to_depth(d)),
                    Hit::Mode => appwin::do_command(appwin::CMD_TOGGLE_WRITE),
                    Hit::Dirty => appwin::do_command(appwin::CMD_TOGGLE_DIRTY),
                    Hit::Command(c) => appwin::do_command(c),
                }
            }
            0
        }
        WM_MOUSEMOVE => {
            let (x, y) = xy(lp);
            theme::tips_hover(hwnd, x, y);
            let h = hit_at(x, y).map(|(_, h)| h);
            if HOT.with(|c| *c.borrow() != h) {
                HOT.with(|c| *c.borrow_mut() = h);
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            let mut t = TRACKMOUSEEVENT {
                cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                dwFlags: 2, // TME_LEAVE
                hwndTrack: hwnd,
                dwHoverTime: 0,
            };
            TrackMouseEvent(&mut t);
            0
        }
        WM_MOUSELEAVE => {
            HOT.with(|c| *c.borrow_mut() = None);
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
