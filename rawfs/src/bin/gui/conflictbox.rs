//! The name-conflict dialog: what to do when a moved entry meets an entry with
//! the same name. Same form as `msgbox` (own window class, modal loop, painted
//! controls); three stacked option buttons (Replace, Keep both, Skip), an
//! optional "do the same for the next conflicts" box and Cancel, which is the
//! initial focus so Enter never replaces anything.
use crate::appwin;
use crate::draw::{self, Shape};
use crate::shell;
use crate::theme::{self, Fonts, Gfx, Pal};
use crate::util::{inside, w, xy, POPUP_CAPTION};
use core::cell::RefCell;
use core::ptr::null_mut;
use rawfscore::app::conflict::{Conflict, ConflictAnswer, Reply};
use rawfscore::fs_core::{Entry, human_bytes};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyState};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const CLASS: &str = "RawFSManagerConflict";

/// The focusable items, in Tab order.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Item {
    Replace,
    KeepBoth,
    Skip,
    Same,
    Cancel,
}

struct State {
    /// "'x' already exists in /folder".
    text: String,
    /// The table: the header of the size column, then the two rows (label,
    /// size). `Entry` carries no time, so there is no modified column.
    head: String,
    rows: [[String; 2]; 2],
    /// Option titles and hints (Replace, Keep both, Skip).
    titles: [String; 3],
    hints: [String; 3],
    same_label: String,
    cancel_label: String,
    /// Height of the wrapped text, measured once.
    text_h: i32,
    /// The items that exist (the box only when more conflicts follow).
    items: Vec<Item>,
    rects: Vec<RECT>,
    focus: usize,
    hot: Option<usize>,
    same: bool,
    reply: Option<Reply>,
}

/// The size shown for an entry: nothing for a folder.
fn size_cell(e: &Entry) -> String {
    if e.is_dir {
        String::new()
    } else {
        human_bytes(e.size)
    }
}

fn fill(s: &str, a: &str, b: &str) -> String {
    s.replace("{0}", a).replace("{1}", b)
}

/// Asks the user what to do about `conflict`. `keep_name` is the free name
/// "Keep both" would give the new entry. Blocks (modal, own message loop) and
/// must be called on the window thread.
pub fn ask(conflict: &Conflict, keep_name: &str) -> Reply {
    theme::tips_hide();
    let tr = appwin::tr;
    let mut items = vec![Item::Replace, Item::KeepBoth, Item::Skip];
    if conflict.more {
        items.push(Item::Same);
    }
    items.push(Item::Cancel);
    let focus = items.len() - 1;
    let state = Box::new(RefCell::new(State {
        text: fill(&tr("conflict.exists"), &conflict.name, &conflict.folder),
        head: tr("conflict.size"),
        rows: [
            [tr("conflict.existing"), size_cell(&conflict.existing)],
            [
                fill(&tr("conflict.incoming"), &conflict.source.name, ""),
                size_cell(&conflict.source),
            ],
        ],
        titles: [
            tr("conflict.replace"),
            tr("conflict.keep_both"),
            tr("conflict.skip"),
        ],
        hints: [
            fill(&tr("conflict.replace_hint"), &conflict.name, ""),
            fill(&tr("conflict.keep_both_hint"), keep_name, ""),
            tr("conflict.skip_hint"),
        ],
        same_label: tr("conflict.same_for_next"),
        cancel_label: tr("conflict.cancel"),
        text_h: 0,
        items,
        rects: Vec::new(),
        focus,
        hot: None,
        same: false,
        reply: None,
    }));
    let cancel = Reply::once(ConflictAnswer::Cancel);
    // SAFETY: the window only reads `state` while it is alive: the pointer is
    // cleared and the window destroyed before this function returns.
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = w(CLASS);
        shell::ensure_class(CLASS, Some(proc));
        let owner = appwin::main_hwnd();
        // WS_POPUP | WS_CAPTION | WS_SYSMENU
        let hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            w(&tr("conflict.title")).as_ptr(),
            POPUP_CAPTION,
            0,
            0,
            theme::s(WIDTH),
            theme::s(300),
            owner,
            null_mut(),
            hinst,
            null_mut(),
        );
        if hwnd.is_null() {
            return cancel;
        }
        SetWindowLongPtrW(
            hwnd,
            GWLP_USERDATA,
            &*state as *const RefCell<State> as isize,
        );

        // The height follows the wrapped text and the items.
        let wd = theme::s(WIDTH);
        let dc = GetDC(hwnd);
        let th = theme::measure(
            dc,
            &state.borrow().text,
            theme::shared().lead,
            Some(wd - theme::s(82)),
        )
        .1;
        ReleaseDC(hwnd, dc);
        state.borrow_mut().text_h = th;
        let ht = layout(&state.borrow(), wd).1;

        shell::place_centered(hwnd, owner, wd, ht);
        shell::run_modal(hwnd, owner, hwnd, || state.borrow().reply.is_none(), |_| false);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        DestroyWindow(hwnd);
    }
    let reply = state.borrow().reply;
    reply.unwrap_or(cancel)
}

/// Client width in design pixels.
const WIDTH: i32 = 540;

/// Where everything goes for a client of width `wd` (scaled pixels): the
/// rectangles of the items, in the order of `State::items`, and the height
/// of the client. The table rows are returned apart.
fn layout(st: &State, wd: i32) -> (Vec<RECT>, i32, [i32; 3]) {
    let s = theme::s;
    let mut y = s(22) + st.text_h.max(s(28)) + s(14);
    let table = [y, y + s(22), y + s(22) + s(26)];
    y += s(22) + s(26) * 2 + s(16);
    let mut rects = Vec::new();
    for i in 0..3 {
        rects.push(RECT {
            left: s(20),
            top: y,
            right: wd - s(20),
            bottom: y + s(54),
        });
        y += s(54) + if i < 2 { s(8) } else { 0 };
    }
    y += s(16);
    if st.items.contains(&Item::Same) {
        rects.push(RECT {
            left: s(20),
            top: y,
            right: wd - s(20),
            bottom: y + s(26),
        });
        y += s(26) + s(16);
    }
    rects.push(RECT {
        left: wd - s(20) - s(110),
        top: y,
        right: wd - s(20),
        bottom: y + s(34),
    });
    y += s(34) + s(16);
    (rects, y, table)
}

/// The 2 px keyboard ring around `r`, drawn only after keyboard use.
fn ring(g: &Gfx, pal: &Pal, r: &RECT, rad: i32) {
    for d in [theme::s(2), theme::s(3)] {
        let rr = RECT {
            left: r.left - d,
            top: r.top - d,
            right: r.right + d,
            bottom: r.bottom + d,
        };
        g.round(&rr, rad + d, None, Some(pal.ink));
    }
}

fn paint(hwnd: HWND, state: &RefCell<State>) {
    shell::paint_page(hwnd, |dc, g, pal, f, rc| {
        let mut st = state.borrow_mut();
        draw_all(dc, &g, &pal, &f, &rc, &mut st);
    });
}

fn draw_all(dc: HDC, g: &Gfx, pal: &Pal, f: &Fonts, rc: &RECT, st: &mut State) {
    let s = theme::s;
    let (rects, _, table) = layout(st, rc.right);
    draw::shape(dc, Shape::Warn, s(20), s(20), s(28));
    let tr = RECT {
        left: s(62),
        top: s(22),
        right: rc.right - s(20),
        bottom: s(22) + st.text_h.max(s(28)),
    };
    theme::paragraph(dc, &st.text, &tr, f.lead, pal.ink);

    // The table: columns label, size.
    let x0 = s(62);
    let right = rc.right - s(20);
    let c1 = x0 + s(180);
    let cell = |x: i32, x2: i32, y: i32, h: i32, t: &str, font, color| {
        let r = RECT {
            left: x,
            top: y,
            right: x2 - s(8),
            bottom: y + h,
        };
        theme::text(dc, t, &r, font, color, 0);
    };
    cell(c1, right, table[0], s(22), &st.head, f.small, pal.dim);
    theme::fill(
        dc,
        &RECT {
            left: x0,
            top: table[1] - 1,
            right,
            bottom: table[1],
        },
        pal.div,
    );
    for (i, row) in st.rows.iter().enumerate() {
        let y = table[1 + i];
        cell(x0, c1, y, s(26), &row[0], f.body, pal.ink);
        cell(c1, right, y, s(26), &row[1], f.body, pal.ink);
    }

    // The items.
    let mut out = Vec::new();
    for (i, item) in st.items.clone().into_iter().enumerate() {
        let r = rects[i];
        let hot = st.hot == Some(i);
        let focus = st.focus == i && theme::keyboard_used();
        match item {
            Item::Replace | Item::KeepBoth | Item::Skip => {
                let k = i.min(2);
                let fill = if hot { pal.btn_hot } else { pal.card };
                g.round(&r, s(6), Some(fill), Some(pal.btn_line));
                if focus {
                    ring(g, pal, &r, s(6));
                }
                let t = RECT {
                    left: r.left + s(16),
                    top: r.top + s(7),
                    right: r.right - s(16),
                    bottom: r.top + s(29),
                };
                theme::text(dc, &st.titles[k], &t, f.bold, pal.ink, 0);
                let h = RECT {
                    top: r.top + s(29),
                    bottom: r.top + s(48),
                    ..t
                };
                theme::text(dc, &st.hints[k], &h, f.small, pal.dim, 0);
            }
            Item::Same => {
                let bx = RECT {
                    left: r.left + s(2),
                    top: r.top + (r.bottom - r.top - s(18)) / 2,
                    right: r.left + s(2) + s(18),
                    bottom: r.top + (r.bottom - r.top - s(18)) / 2 + s(18),
                };
                if st.same {
                    let fill = if pal.hc { pal.primary_bg } else { pal.accent };
                    g.round(&bx, s(4), Some(fill), None);
                    g.tick(bx.left, bx.top, s(18), pal.primary_fg);
                } else {
                    let fill = if hot { pal.btn_hot } else { pal.card };
                    g.round(&bx, s(4), Some(fill), Some(pal.btn_line));
                }
                if focus {
                    ring(g, pal, &bx, s(4));
                }
                let t = RECT {
                    left: bx.right + s(10),
                    top: r.top,
                    right: r.right,
                    bottom: r.bottom,
                };
                theme::text(dc, &st.same_label, &t, f.lead, pal.ink, 0);
            }
            Item::Cancel => {
                theme::button(
                    dc,
                    g,
                    pal,
                    f,
                    &r,
                    &st.cancel_label,
                    theme::Kind::Primary,
                    theme::BtnState {
                        hot,
                        focus: st.focus == i,
                        enabled: true,
                    },
                );
            }
        }
        out.push(r);
    }
    st.rects = out;
}

/// Activates the focused (or clicked) item: an option answers, the box
/// toggles, Cancel cancels.
fn activate(st: &mut State, i: usize) {
    let once = |a| Reply {
        answer: a,
        remember: false,
    };
    let Some(item) = st.items.get(i).copied() else {
        return;
    };
    let remember = st.same;
    st.reply = Some(match item {
        Item::Replace => Reply {
            answer: ConflictAnswer::Replace,
            remember,
        },
        Item::KeepBoth => Reply {
            answer: ConflictAnswer::KeepBoth,
            remember,
        },
        Item::Skip => Reply {
            answer: ConflictAnswer::Skip,
            remember,
        },
        Item::Same => {
            st.same = !st.same;
            return;
        }
        Item::Cancel => once(ConflictAnswer::Cancel),
    });
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<State>;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    let state = &*ptr;
    let cancel = || state.borrow_mut().reply = Some(Reply::once(ConflictAnswer::Cancel));
    let item_at = |lp: LPARAM| {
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
            cancel();
            0
        }
        WM_KEYDOWN => {
            theme::note_input(msg, wp);
            match wp as u16 {
                0x1B => cancel(), // Esc
                0x0D | 0x20 => {
                    // Enter or Space
                    let f = state.borrow().focus;
                    activate(&mut state.borrow_mut(), f);
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
                // Tab and Up/Down; Shift+Tab and Up go back.
                0x09 | 0x26 | 0x28 => {
                    let back = if wp as u16 == 0x09 {
                        GetKeyState(0x10 /* VK_SHIFT */) < 0
                    } else {
                        wp as u16 == 0x26
                    };
                    let mut st = state.borrow_mut();
                    let n = st.items.len();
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
            if let Some(i) = item_at(lp) {
                state.borrow_mut().focus = i;
                activate(&mut state.borrow_mut(), i);
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_MOUSEMOVE => {
            let h = item_at(lp);
            if state.borrow().hot != h {
                state.borrow_mut().hot = h;
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
