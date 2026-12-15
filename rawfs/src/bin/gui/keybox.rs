//! The "encrypted content" dialog: asks for the passphrase or raw key of one
//! of the locked parts of a volume. The window is painted like the form
//! dialogs (a painted box around a native EDIT, painted buttons); the list of
//! parts, the two radio buttons and the "show" checkbox are painted too. The
//! secret lives only in the EDIT and in the reply; the EDIT is wiped before
//! the window goes away.
use crate::appwin;
use crate::draw::{self, Shape};
use crate::shell;
use crate::theme::{self, Pal};
use crate::util::{inside, w, xy, POPUP_CAPTION};
use core::cell::RefCell;
use core::ptr::null_mut;
use rawfscore::fs_core::{LockedPart, SecretKind};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetFocus, GetKeyState, SetFocus,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const CLASS: &str = "RawFSManagerKeyBox";
const ID_EDIT: i32 = 400;
/// Rows of the list shown at once (more scroll).
const MAX_ROWS: usize = 4;

/// What the user chose in the key dialog.
pub enum KeyReply {
    /// Try to unlock `part` with `secret`.
    Unlock { part: String, secret: String },
    /// Leave everything locked and open the disk.
    OpenLocked,
}

/// Where the keyboard focus is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    List,
    Radio,
    Edit,
    Show,
    Unlock,
    Open,
}

/// What a mouse position is over.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hit {
    Row(usize),
    Pass,
    Hex,
    Show,
    Unlock,
    Open,
}

/// The texts, read once before the window opens.
struct Texts {
    intro: String,
    passphrase: String,
    hex_key: String,
    show: String,
    wrong: String,
    memory: String,
    unlock: String,
    open: String,
}

/// Every rectangle of the client area, fixed when the window opens.
#[derive(Default)]
struct Layout {
    intro: RECT,
    list: RECT,
    rows: usize,
    radio_row: bool,
    pass: RECT,
    hex: RECT,
    edit_box: RECT,
    show: RECT,
    error: RECT,
    note: RECT,
    unlock: RECT,
    open: RECT,
    height: i32,
}

struct State {
    parts: Vec<(String, String, SecretKind)>,
    texts: Texts,
    lay: Layout,
    sel: usize,
    top: usize,
    /// The mode chosen with the radio buttons (parts that accept either).
    hex: bool,
    show: bool,
    focus: Slot,
    hot: Option<Hit>,
    error: Option<String>,
    edit: isize,
    /// The EDIT's fonts: the system one for the text, Arial for the dots
    /// (the bullet of the system font draws differently from one machine
    /// to the next).
    font_plain: isize,
    font_dots: isize,
    result: Option<KeyReply>,
}

impl State {
    /// Whether the selected part is typed as a raw key.
    fn hex_mode(&self) -> bool {
        match self.parts.get(self.sel).map(|p| p.2) {
            Some(SecretKind::Passphrase) | None => false,
            Some(SecretKind::RawKey) => true,
            Some(SecretKind::Either) => self.hex,
        }
    }

    /// Whether the radio buttons are shown (the selected part takes either).
    fn radios(&self) -> bool {
        self.parts.get(self.sel).map(|p| p.2) == Some(SecretKind::Either)
    }

    /// The focus order, without what is not shown.
    fn slots(&self) -> Vec<Slot> {
        let mut v = vec![Slot::List];
        if self.radios() {
            v.push(Slot::Radio);
        }
        v.extend([Slot::Edit, Slot::Show, Slot::Unlock, Slot::Open]);
        v
    }

    fn keep_visible(&mut self) {
        let rows = self.lay.rows.max(1);
        if self.sel < self.top {
            self.top = self.sel;
        } else if self.sel >= self.top + rows {
            self.top = self.sel + 1 - rows;
        }
    }

    fn row_rect(&self, i: usize) -> RECT {
        let h = theme::s(32);
        let top = self.lay.list.top + theme::s(1) + (i - self.top) as i32 * h;
        RECT {
            left: self.lay.list.left + theme::s(1),
            top,
            right: self.lay.list.right - theme::s(1),
            bottom: top + h,
        }
    }

    fn hit(&self, x: i32, y: i32) -> Option<Hit> {
        let l = &self.lay;
        if inside(&l.unlock, x, y) {
            return Some(Hit::Unlock);
        }
        if inside(&l.open, x, y) {
            return Some(Hit::Open);
        }
        if inside(&l.show, x, y) {
            return Some(Hit::Show);
        }
        if self.radios() {
            if inside(&l.pass, x, y) {
                return Some(Hit::Pass);
            }
            if inside(&l.hex, x, y) {
                return Some(Hit::Hex);
            }
        }
        let last = (self.top + l.rows).min(self.parts.len());
        (self.top..last)
            .find(|&i| inside(&self.row_rect(i), x, y))
            .map(Hit::Row)
    }
}

/// Asks for the secret of one of the locked `parts`. `error` is shown in the
/// dialog (a failed earlier try). Blocks (modal) on the window thread.
/// The state of a fresh dialog.
fn new_state(parts: &[LockedPart], error: Option<&str>) -> Box<RefCell<State>> {
    let texts = Texts {
        intro: appwin::tr("key.intro"),
        passphrase: appwin::tr("key.passphrase"),
        hex_key: appwin::tr("key.hex_key"),
        show: appwin::tr("key.show"),
        wrong: appwin::tr("key.wrong"),
        memory: appwin::tr("key.memory_only"),
        unlock: appwin::tr("key.unlock"),
        open: appwin::tr("key.open_locked"),
    };
    Box::new(RefCell::new(State {
        parts: parts
            .iter()
            .map(|p| (p.id.clone(), p.label.clone(), p.accepts))
            .collect(),
        texts,
        lay: Layout::default(),
        sel: 0,
        top: 0,
        hex: false,
        show: false,
        focus: Slot::Edit,
        hot: None,
        error: error.map(str::to_string),
        edit: 0,
        font_plain: 0,
        font_dots: 0,
        result: None,
    }))
}

/// The edit's two fonts: the plain one, and Arial for the bullets that hide
/// the text.
fn set_fonts(state: &RefCell<State>, edit: HWND) {
    unsafe {
        let plain = theme::system_message_font();
        let mut lf: LOGFONTW = core::mem::zeroed();
        GetObjectW(
            plain as _,
            size_of::<LOGFONTW>() as i32,
            (&mut lf as *mut LOGFONTW).cast(),
        );
        lf.lfFaceName = [0; 32];
        for (i, c) in "Arial".encode_utf16().enumerate() {
            lf.lfFaceName[i] = c;
        }
        let dots = CreateFontIndirectW(&lf);
        {
            let mut st = state.borrow_mut();
            st.edit = edit as isize;
            st.font_plain = plain as isize;
            st.font_dots = dots as isize;
        }
        // The text is hidden at first: bullets of Arial.
        SendMessageW(edit, WM_SETFONT, dots as usize, 1);
        SendMessageW(edit, 0xCC /* EM_SETPASSWORDCHAR */, 0x2022, 0);
    }
}

pub fn ask(parts: &[LockedPart], error: Option<&str>) -> KeyReply {
    if parts.is_empty() {
        return KeyReply::OpenLocked;
    }
    theme::tips_hide();
    let title = appwin::tr("key.title");
    let state = new_state(parts, error);
    // SAFETY: the window only reads `state` while it is alive: the pointer is
    // cleared and the window destroyed before this function returns.
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = w(CLASS);
        shell::ensure_class(CLASS, Some(proc));
        let owner = appwin::main_hwnd();
        let wd = theme::s(460);
        // WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN
        let hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            w(&title).as_ptr(),
            POPUP_CAPTION | WS_CLIPCHILDREN,
            0,
            0,
            wd,
            theme::s(300),
            owner,
            null_mut(),
            hinst,
            null_mut(),
        );
        if hwnd.is_null() {
            return KeyReply::OpenLocked;
        }
        SetWindowLongPtrW(
            hwnd,
            GWLP_USERDATA,
            &*state as *const RefCell<State> as isize,
        );
        let edit = shell::create_edit(hwnd, ID_EDIT, "", ES_PASSWORD as u32);
        if edit.is_null() {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            DestroyWindow(hwnd);
            return KeyReply::OpenLocked;
        }
        set_fonts(&state, edit);

        // The client height follows the content.
        let dc = GetDC(hwnd);
        let lay = build_layout(dc, &state.borrow(), wd);
        ReleaseDC(hwnd, dc);
        let ht = lay.height;
        let b = lay.edit_box;
        MoveWindow(
            edit,
            b.left + theme::s(10),
            b.top + theme::s(7),
            b.right - b.left - theme::s(20),
            theme::s(20),
            1,
        );
        state.borrow_mut().lay = lay;
        shell::place_centered(hwnd, owner, wd, ht);
        shell::run_modal(
            hwnd,
            owner,
            edit,
            || state.borrow().result.is_none(),
            |msg| {
                if theme::note_input(msg.message, msg.wParam) {
                    RedrawWindow(hwnd, std::ptr::null(), null_mut(), 0x81);
                }
                let ours = msg.hwnd == hwnd || msg.hwnd == edit;
                // No WM_CHAR follows a handled key, so no beep.
                ours && msg.message == WM_KEYDOWN && on_key(hwnd, &state, msg.wParam as u16)
            },
        );
        // The secret must not outlive the dialog.
        wipe_edit(edit);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        DestroyWindow(hwnd);
        // The bullet font is this dialog's own (the plain one is shared).
        DeleteObject(state.borrow().font_dots as _);
    }
    let result = state.borrow_mut().result.take();
    result.unwrap_or(KeyReply::OpenLocked)
}

/// The rectangles of a client area `wd` wide, and the height that holds them.
fn build_layout(dc: HDC, st: &State, wd: i32) -> Layout {
    let f = theme::shared();
    let s = theme::s;
    let (m, inner) = (s(16), wd - s(32));
    let mut l = Layout::default();
    let mut y = s(18);
    // Intro.
    let ih = theme::measure(dc, &st.texts.intro, f.lead, Some(inner)).1;
    l.intro = RECT {
        left: m,
        top: y,
        right: m + inner,
        bottom: y + ih,
    };
    y += ih + s(12);
    // The list of locked parts.
    l.rows = st.parts.len().min(MAX_ROWS);
    let lh = l.rows as i32 * s(32) + s(2);
    l.list = RECT {
        left: m,
        top: y,
        right: m + inner,
        bottom: y + lh,
    };
    y += lh + s(12);
    // The radio row is reserved when any part takes either secret.
    l.radio_row = st.parts.iter().any(|p| p.2 == SecretKind::Either);
    if l.radio_row {
        let pw = theme::measure(dc, &st.texts.passphrase, f.lead, None).0 + s(28);
        let hw = theme::measure(dc, &st.texts.hex_key, f.lead, None).0 + s(28);
        l.pass = RECT {
            left: m,
            top: y,
            right: m + pw,
            bottom: y + s(24),
        };
        l.hex = RECT {
            left: m + pw + s(20),
            top: y,
            right: m + pw + s(20) + hw,
            bottom: y + s(24),
        };
        y += s(24) + s(8);
    }
    l.edit_box = RECT {
        left: m,
        top: y,
        right: m + inner,
        bottom: y + s(34),
    };
    y += s(34) + s(8);
    let sw = theme::measure(dc, &st.texts.show, f.lead, None).0 + s(28);
    l.show = RECT {
        left: m,
        top: y,
        right: m + sw,
        bottom: y + s(24),
    };
    y += s(24) + s(6);
    // One line for the error, kept free so the window never jumps.
    l.error = RECT {
        left: m,
        top: y,
        right: m + inner,
        bottom: y + s(20),
    };
    y += s(20) + s(4);
    let nh = theme::measure(dc, &st.texts.memory, f.small, Some(inner)).1;
    l.note = RECT {
        left: m,
        top: y,
        right: m + inner,
        bottom: y + nh,
    };
    y += nh + s(16);
    // Buttons, right-aligned: Unlock rightmost.
    let bw = |t: &str| (theme::measure(dc, t, f.name, None).0 + s(36)).max(s(110));
    let (uw, ow) = (bw(&st.texts.unlock), bw(&st.texts.open));
    let (right, bh) = (wd - m, s(34));
    l.unlock = RECT {
        left: right - uw,
        top: y,
        right,
        bottom: y + bh,
    };
    l.open = RECT {
        left: l.unlock.left - s(8) - ow,
        top: y,
        right: l.unlock.left - s(8),
        bottom: y + bh,
    };
    l.height = y + bh + s(18);
    l
}

/// Moves the keyboard focus to `slot`.
fn focus_to(hwnd: HWND, state: &RefCell<State>, slot: Slot) {
    let edit = {
        let mut st = state.borrow_mut();
        st.focus = slot;
        st.edit as HWND
    };
    // SAFETY: plain focus calls on this window and its own EDIT.
    unsafe {
        if slot == Slot::Edit {
            SetFocus(edit);
            SendMessageW(edit, 0xB1 /* EM_SETSEL */, 0, -1);
        } else {
            SetFocus(hwnd); // the EDIT lets go
        }
        InvalidateRect(hwnd, std::ptr::null(), 0);
    }
}

/// Selects a row of the list.
fn select(hwnd: HWND, state: &RefCell<State>, i: usize) {
    {
        let mut st = state.borrow_mut();
        if i >= st.parts.len() {
            return;
        }
        st.sel = i;
        st.keep_visible();
    }
    // SAFETY: repaint request on this window.
    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
}

fn set_hex(hwnd: HWND, state: &RefCell<State>, hex: bool) {
    state.borrow_mut().hex = hex;
    // SAFETY: repaint request on this window.
    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
}

/// Switches the EDIT between dots and the plain text.
fn toggle_show(hwnd: HWND, state: &RefCell<State>) {
    let (show, edit, font) = {
        let mut st = state.borrow_mut();
        st.show = !st.show;
        let f = if st.show { st.font_plain } else { st.font_dots };
        (st.show, st.edit as HWND, f)
    };
    // SAFETY: messages to this window's own EDIT.
    unsafe {
        // EM_SETPASSWORDCHAR: 0 shows the text, a bullet hides it.
        SendMessageW(edit, WM_SETFONT, font as usize, 1);
        SendMessageW(edit, 0xCC, if show { 0 } else { 0x2022 }, 0);
        InvalidateRect(edit, std::ptr::null(), 1);
        InvalidateRect(hwnd, std::ptr::null(), 0);
    }
}

/// Keys of the dialog; true when the key was used.
fn on_key(hwnd: HWND, state: &RefCell<State>, vk: u16) -> bool {
    let (focus, slots) = {
        let st = state.borrow();
        (st.focus, st.slots())
    };
    match vk {
        0x1B => {
            // Esc: leave everything locked.
            state.borrow_mut().result = Some(KeyReply::OpenLocked);
        }
        0x09 => {
            // SAFETY: reads the Shift key state.
            let back = unsafe {
                GetKeyState(0x10 /* VK_SHIFT */)
            } < 0;
            let pos = slots.iter().position(|s| *s == focus).unwrap_or(0);
            let n = slots.len();
            focus_to(hwnd, state, slots[(pos + if back { n - 1 } else { 1 }) % n]);
        }
        0x0D => {
            if focus == Slot::Open {
                state.borrow_mut().result = Some(KeyReply::OpenLocked);
            } else {
                try_unlock(hwnd, state);
            }
        }
        0x20 if focus != Slot::Edit => match focus {
            Slot::Show => toggle_show(hwnd, state),
            Slot::Unlock => try_unlock(hwnd, state),
            Slot::Open => state.borrow_mut().result = Some(KeyReply::OpenLocked),
            _ => {}
        },
        0x25..=0x28 if focus != Slot::Edit => {
            let down = matches!(vk, 0x28 | 0x27);
            match focus {
                Slot::List => {
                    let sel = state.borrow().sel;
                    let n = state.borrow().parts.len();
                    if down && sel + 1 < n {
                        select(hwnd, state, sel + 1);
                    } else if !down && sel > 0 {
                        select(hwnd, state, sel - 1);
                    }
                }
                Slot::Radio => set_hex(hwnd, state, down),
                _ => return false,
            }
        }
        _ => return false,
    }
    true
}

/// The text of the EDIT, exactly as typed. The UTF-16 copy is cleared.
fn edit_text(edit: HWND) -> String {
    // SAFETY: standard text messages to this window's own EDIT, with a buffer
    // of the length the control reported.
    unsafe {
        let len = SendMessageW(edit, WM_GETTEXTLENGTH, 0, 0).max(0) as usize;
        let mut buf = vec![0u16; len + 1];
        SendMessageW(edit, WM_GETTEXT, len + 1, buf.as_mut_ptr() as isize);
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let s = String::from_utf16_lossy(&buf[..end]);
        buf.fill(0);
        std::hint::black_box(&buf);
        s
    }
}

/// Overwrites the EDIT text, then empties it.
fn wipe_edit(edit: HWND) {
    // SAFETY: text messages to the EDIT while it is still alive.
    unsafe {
        let len = SendMessageW(edit, WM_GETTEXTLENGTH, 0, 0).max(0) as usize;
        let blank = w(&" ".repeat(len));
        SetWindowTextW(edit, blank.as_ptr());
        SetWindowTextW(edit, w("").as_ptr());
    }
}

/// Whether `s` is a raw key: not empty, an even number of hex digits.
fn valid_hex(s: &str) -> bool {
    !s.is_empty() && s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Checks the typed secret; a good one ends the dialog, a bad one shows the
/// "wrong" text and keeps the window.
fn try_unlock(hwnd: HWND, state: &RefCell<State>) {
    let (edit, hex) = {
        let st = state.borrow();
        (st.edit as HWND, st.hex_mode())
    };
    let secret = edit_text(edit);
    let ok = if hex {
        valid_hex(&secret)
    } else {
        !secret.is_empty()
    };
    if ok {
        let mut st = state.borrow_mut();
        let part = st.parts[st.sel].0.clone();
        st.result = Some(KeyReply::Unlock { part, secret });
    } else {
        {
            let mut st = state.borrow_mut();
            let wrong = st.texts.wrong.clone();
            st.error = Some(wrong);
        }
        focus_to(hwnd, state, Slot::Edit);
    }
}

fn paint(hwnd: HWND, state: &RefCell<State>) {
    shell::paint_page(hwnd, |dc, g, pal, f, _rc| {
        let st = state.borrow();
        let l = &st.lay;
        let s = theme::s;
        let ring = theme::keyboard_used();
        let focus_line = |on: bool| if on && ring { pal.accent } else { pal.btn_line };
        theme::paragraph(dc, &st.texts.intro, &l.intro, f.lead, pal.ink);

        // The list.
        g.round(
            &l.list,
            s(6),
            Some(pal.card),
            Some(focus_line(st.focus == Slot::List)),
        );
        let last = (st.top + l.rows).min(st.parts.len());
        for i in st.top..last {
            let r = st.row_rect(i);
            if i == st.sel {
                g.round(&r, s(5), Some(pal.sel), None);
            }
            let sz = s(18);
            draw::shape(
                dc,
                Shape::Locked,
                r.left + s(10),
                r.top + (s(32) - sz) / 2,
                sz,
            );
            let tr = RECT {
                left: r.left + s(38),
                right: r.right - s(8),
                ..r
            };
            theme::text(dc, &st.parts[i].1, &tr, f.lead, pal.ink, 0);
        }

        // The radio buttons.
        if st.radios() {
            let hex = st.hex_mode();
            for (r, label, on) in [
                (&l.pass, &st.texts.passphrase, !hex),
                (&l.hex, &st.texts.hex_key, hex),
            ] {
                let d = s(16);
                let c = RECT {
                    left: r.left,
                    top: r.top + (r.bottom - r.top - d) / 2,
                    right: r.left + d,
                    bottom: r.top + (r.bottom - r.top - d) / 2 + d,
                };
                g.round(
                    &c,
                    d / 2,
                    Some(pal.card),
                    Some(if on { pal.accent } else { pal.btn_line }),
                );
                if on {
                    let dot = RECT {
                        left: c.left + s(4),
                        top: c.top + s(4),
                        right: c.right - s(4),
                        bottom: c.bottom - s(4),
                    };
                    g.circle(&dot, pal.accent);
                    if st.focus == Slot::Radio && ring {
                        g.round(r, s(4), None, Some(pal.accent));
                    }
                }
                let tr = RECT {
                    left: c.right + s(8),
                    ..*r
                };
                theme::text(dc, label, &tr, f.lead, pal.ink, 0);
            }
        }

        // The EDIT frame.
        // SAFETY: asks Windows which window has the keyboard focus.
        let edit_focus = unsafe { GetFocus() } == st.edit as HWND;
        g.round(
            &l.edit_box,
            s(6),
            Some(pal.card),
            Some(if edit_focus { pal.accent } else { pal.btn_line }),
        );

        // The "show" checkbox.
        let d = s(16);
        let cb = RECT {
            left: l.show.left,
            top: l.show.top + (l.show.bottom - l.show.top - d) / 2,
            right: l.show.left + d,
            bottom: l.show.top + (l.show.bottom - l.show.top - d) / 2 + d,
        };
        if st.show {
            g.round(&cb, s(4), Some(pal.accent), None);
            g.tick(cb.left, cb.top, d, pal.primary_fg);
        } else {
            g.round(&cb, s(4), Some(pal.card), Some(pal.btn_line));
        }
        if st.focus == Slot::Show && ring {
            g.round(&l.show, s(4), None, Some(pal.accent));
        }
        let tr = RECT {
            left: cb.right + s(8),
            ..l.show
        };
        theme::text(dc, &st.texts.show, &tr, f.lead, pal.ink, 0);

        // The error, then the note.
        if let Some(e) = &st.error {
            theme::text(dc, e, &l.error, f.lead, pal.tone(Shape::Err).1, 0);
        }
        theme::paragraph(dc, &st.texts.memory, &l.note, f.small, pal.dim);

        // The buttons.
        for (r, label, kind, hit, slot) in [
            (
                &l.open,
                &st.texts.open,
                theme::Kind::Secondary,
                Hit::Open,
                Slot::Open,
            ),
            (
                &l.unlock,
                &st.texts.unlock,
                theme::Kind::Primary,
                Hit::Unlock,
                Slot::Unlock,
            ),
        ] {
            theme::button(
                dc,
                &g,
                &pal,
                &f,
                r,
                label,
                kind,
                theme::BtnState {
                    hot: st.hot == Some(hit),
                    focus: st.focus == slot && ring,
                    enabled: true,
                },
            );
        }
    });
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    // SAFETY: the pointer is set by `ask` and cleared before the window is
    // destroyed, so while it is non-null it points to a live State.
    unsafe {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<State>;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wp, lp);
        }
        let state = &*ptr;
        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                paint(hwnd, state);
                0
            }
            WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
                let pal = Pal::get();
                shell::control_colors(wp as HDC, &pal, pal.ink) as LRESULT
            }
            WM_CLOSE => {
                state.borrow_mut().result = Some(KeyReply::OpenLocked);
                0
            }
            WM_COMMAND => {
                // Notifications of the EDIT: focus (the frame follows) and
                // typing (the old error goes away).
                match (wp >> 16) & 0xffff {
                    0x100 => state.borrow_mut().focus = Slot::Edit, // EN_SETFOCUS
                    0x300 => state.borrow_mut().error = None,       // EN_CHANGE
                    _ => {}
                }
                InvalidateRect(hwnd, std::ptr::null(), 0);
                0
            }
            WM_LBUTTONDOWN => {
                theme::note_input(msg, wp);
                let (x, y) = xy(lp);
                let hit = state.borrow().hit(x, y);
                match hit {
                    Some(Hit::Row(i)) => {
                        select(hwnd, state, i);
                        focus_to(hwnd, state, Slot::List);
                    }
                    Some(Hit::Pass) => {
                        set_hex(hwnd, state, false);
                        focus_to(hwnd, state, Slot::Radio);
                    }
                    Some(Hit::Hex) => {
                        set_hex(hwnd, state, true);
                        focus_to(hwnd, state, Slot::Radio);
                    }
                    Some(Hit::Show) => {
                        toggle_show(hwnd, state);
                        focus_to(hwnd, state, Slot::Show);
                    }
                    Some(Hit::Unlock) => try_unlock(hwnd, state),
                    Some(Hit::Open) => state.borrow_mut().result = Some(KeyReply::OpenLocked),
                    None => {}
                }
                0
            }
            WM_MOUSEWHEEL => {
                let delta = ((wp >> 16) & 0xffff) as i16;
                {
                    let mut st = state.borrow_mut();
                    let max = st.parts.len().saturating_sub(st.lay.rows);
                    st.top = if delta > 0 {
                        st.top.saturating_sub(1)
                    } else {
                        (st.top + 1).min(max)
                    };
                }
                InvalidateRect(hwnd, std::ptr::null(), 0);
                0
            }
            WM_MOUSEMOVE => {
                let (x, y) = xy(lp);
                let hot = state
                    .borrow()
                    .hit(x, y)
                    .filter(|h| matches!(h, Hit::Unlock | Hit::Open));
                if state.borrow().hot != hot {
                    state.borrow_mut().hot = hot;
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }
}
