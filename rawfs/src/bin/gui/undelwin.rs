//! Recover deleted files: starts the search (own thread, program progress
//! card), then shows what was found in a list window (filter, sort, multiple
//! selection) and copies the chosen entries into a host folder. The volume
//! is only read.
use crate::appwin;
use crate::draw::{self, Shape};
use crate::msgbox;
use crate::progress::{self, Kind};
use crate::shell;
use crate::theme;
use crate::util::{inside, w, xy, POPUP_CAPTION};
use core::cell::RefCell;
use core::ptr::null_mut;
use rawfscore::app::{
    run_undelete_extract, run_undelete_scan, undel_time, UndelCandidate, UndelKind, UndelOrigin, UndelPhase,
    UndelScan, UndelState, UndelTexts,
};
use rawfscore::fs_core::human_bytes;
use rawfscore::fs_ext4::undel::{
    NOTE_CIPHERTEXT, NOTE_CONFLICT, NOTE_INCOMPLETE, NOTE_REMNANTS, NOTE_SIZE_ESTIMATED, NOTE_UNVERIFIED,
};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, GetFocus, GetKeyState, ReleaseCapture, SetCapture, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const CLASS: &str = "RawFSManagerUndelete";

/// The search or the copy of the recovery is over (`wparam` 0: the search,
/// 1: the copy). Handled by the main window, which ends the progress card.
pub const WM_UNDEL_READY: u32 = WM_APP + 72;

const ID_FILTER: i32 = 301;
const EN_CHANGE: usize = 0x300;
const EN_SETFOCUS: usize = 0x100;
const EN_KILLFOCUS: usize = 0x200;

/// The search result waiting for the window thread.
static READY: Mutex<Option<(UndelScan, UndelTexts)>> = Mutex::new(None);
/// How the last copy went: the shape of the message and its text.
static SUMMARY: Mutex<Option<(Shape, String)>> = Mutex::new(None);
/// The list window (0 = none) and whether it is waiting for a copy.
static LIST: AtomicUsize = AtomicUsize::new(0);
static COPYING: AtomicBool = AtomicBool::new(false);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The texts of the engine's phases and of the copy, from the language.
fn texts() -> UndelTexts {
    UndelTexts {
        unknown_folder: appwin::tr("recover.unknown_folder"),
        partial_suffix: appwin::tr("recover.partial_suffix"),
        phases: vec![
            (UndelPhase::Journal, appwin::tr("recover.phase_journal")),
            (UndelPhase::Tables, appwin::tr("recover.phase_tables")),
            (UndelPhase::Live, appwin::tr("recover.phase_live")),
            (UndelPhase::Names, appwin::tr("recover.phase_names")),
            (UndelPhase::Judging, appwin::tr("recover.phase_judging")),
        ],
    }
}

fn say(key: &str, args: &[&dyn std::fmt::Display]) -> String {
    appwin::with_app(|app| app.say(key, args))
}

/// The command: searches the open volume for deleted files.
pub fn start() {
    if appwin::is_busy() || appwin::is_working() {
        appwin::explain_wait();
        return;
    }
    let Some(plan) = appwin::with_app(|app| app.undelete_plan()) else {
        msgbox::info(Shape::Info, &appwin::tr("recover.unsupported"));
        return;
    };
    let texts = texts();
    let shared = progress::begin(Kind::Recover);
    std::thread::spawn(move || {
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_undelete_scan(&plan, &shared, &texts)));
        match ran {
            Ok(result) => {
                appwin::with_app(|app| app.finish_undelete_scan(&result));
                if let Ok(scan) = result {
                    *lock(&READY) = Some((scan, texts));
                }
            }
            Err(_) => {
                let err = rawfscore::fs_core::FsError::Unsupported(appwin::tr("ui.err_internal"));
                appwin::with_app(|app| app.finish_undelete_scan(&Err(err)));
            }
        }
        // SAFETY: posting to our own main window.
        unsafe {
            PostMessageW(appwin::main_hwnd(), WM_UNDEL_READY, 0, 0);
        }
    });
    appwin::refresh_views();
}

/// Called by the main window when `WM_UNDEL_READY` arrives (the progress card
/// is already closed).
pub fn on_done(kind: usize) {
    if kind == 0 {
        open_list();
    } else {
        finished();
    }
}

fn open_list() {
    let Some((scan, texts)) = lock(&READY).take() else {
        return;
    };
    if scan.scan.cancelled {
        return;
    }
    if scan.scan.candidates.is_empty() {
        msgbox::info(Shape::Info, &appwin::tr("recover.none_found"));
        return;
    }
    show_list(scan, texts);
}

/// The copy is over: gives the list back and tells how it went.
fn finished() {
    COPYING.store(false, Relaxed);
    let list = LIST.load(Relaxed) as HWND;
    // SAFETY: our own window, checked with IsWindow.
    unsafe {
        if !list.is_null() && IsWindow(list) != 0 {
            EnableWindow(list, 1);
            SetForegroundWindow(list);
        }
    }
    if let Some((shape, text)) = lock(&SUMMARY).take() {
        msgbox::info(shape, &text);
    }
}

/// Words of the window, taken once from the language.
struct Tx {
    title: String,
    cols: [String; 6],
    state: [String; 3],
    filter: String,
    btn_recover: String,
    btn_all_ok: String,
    btn_clear: String,
    btn_close: String,
    count: String,
    selected: String,
    pick_folder: String,
    need_select: String,
    busy: String,
    origin: [String; 3],
    notes: Vec<(u32, String)>,
    conf: String,
    blocks: String,
    unknown_time: String,
    folder_word: String,
    tips: [String; 3],
}

/// `{0}`, `{1}` of a text replaced by `args`.
fn sub(t: &str, args: &[String]) -> String {
    let mut out = t.to_string();
    for (i, a) in args.iter().enumerate() {
        out = out.replace(&format!("{{{i}}}"), a);
    }
    out
}

impl Tx {
    fn load() -> Tx {
        let t = |k: &str| appwin::tr(&format!("recover.{k}"));
        Tx {
            title: t("title"),
            cols: [t("col_name"), t("col_folder"), t("col_size"), t("col_deleted"), t("col_owner"), t("col_state")],
            state: [t("state_ok"), t("state_partial"), t("state_meta")],
            filter: t("filter"),
            btn_recover: t("btn_recover"),
            btn_all_ok: t("btn_all_ok"),
            btn_clear: t("btn_clear"),
            btn_close: t("btn_close"),
            count: t("count"),
            selected: t("selected"),
            pick_folder: t("pick_folder"),
            need_select: t("need_select"),
            busy: t("busy"),
            origin: [t("origin_table"), t("origin_journal"), t("origin_fc")],
            notes: vec![
                (NOTE_SIZE_ESTIMATED, t("note_size")),
                (NOTE_REMNANTS, t("note_remnants")),
                (NOTE_UNVERIFIED, t("note_unverified")),
                (NOTE_INCOMPLETE, t("note_incomplete")),
                (NOTE_CIPHERTEXT, t("note_cipher")),
                (NOTE_CONFLICT, t("note_conflict")),
            ],
            conf: t("conf"),
            blocks: t("blocks"),
            unknown_time: t("unknown_time"),
            folder_word: t("folder_word"),
            tips: [t("tip_ok"), t("tip_partial"), t("tip_meta")],
        }
    }
}

/// Column widths in percent of the list.
const COLS: [i32; 6] = [22, 22, 10, 14, 10, 22];

struct State {
    scan: Arc<UndelScan>,
    texts: UndelTexts,
    tx: Tx,
    /// The note under the title.
    note: String,
    /// Lowercase name and folder of every candidate (for the filter).
    lname: Vec<String>,
    ldir: Vec<String>,
    /// Candidate ids on screen, in order.
    rows: Vec<usize>,
    sel: BTreeSet<usize>,
    /// Positions in `rows`.
    cursor: usize,
    anchor: usize,
    top: usize,
    sort_col: usize,
    sort_desc: bool,
    filter: String,
    edit: HWND,
    status: String,
    // Geometry of the last paint.
    list: RECT,
    head: RECT,
    track: RECT,
    cols: [i32; 7],
    vis: usize,
    btns: Vec<RECT>,
    hot: Option<usize>,
    drag: bool,
    done: bool,
}

fn row_h() -> i32 {
    theme::s(28)
}

impl State {
    fn cands(&self) -> &[UndelCandidate] {
        &self.scan.scan.candidates
    }

    /// Filters and sorts again, keeping the selection.
    fn rebuild(&mut self) {
        let needle = self.filter.to_lowercase();
        let scan = self.scan.clone();
        let n = scan.scan.candidates.len();
        let mut rows: Vec<usize> = (0..n)
            .filter(|&i| needle.is_empty() || self.lname[i].contains(&needle) || self.ldir[i].contains(&needle))
            .collect();
        let (col, desc) = (self.sort_col, self.sort_desc);
        let list = &scan.scan.candidates;
        rows.sort_by(|&a, &b| {
            let (x, y) = (&list[a], &list[b]);
            let o = match col {
                0 => self.lname[a].cmp(&self.lname[b]),
                1 => self.ldir[a].cmp(&self.ldir[b]),
                2 => x.size.cmp(&y.size),
                3 => x.dtime.cmp(&y.dtime),
                4 => (x.uid, x.gid).cmp(&(y.uid, y.gid)),
                _ => x.state.cmp(&y.state).then(y.confidence.cmp(&x.confidence)),
            };
            let o = if desc { o.reverse() } else { o };
            o.then_with(|| self.lname[a].cmp(&self.lname[b])).then(a.cmp(&b))
        });
        self.rows = rows;
        self.cursor = self.cursor.min(self.rows.len().saturating_sub(1));
        self.anchor = self.anchor.min(self.rows.len().saturating_sub(1));
        self.top = self.top.min(self.rows.len().saturating_sub(self.vis.max(1)));
        self.refresh_status();
    }

    fn refresh_status(&mut self) {
        if self.sel.is_empty() {
            self.status.clear();
            return;
        }
        let list = self.cands();
        let bytes: u64 = self.sel.iter().filter_map(|&i| list.get(i)).map(|c| c.size).sum();
        self.status = sub(&self.tx.selected, &[self.sel.len().to_string(), human_bytes(bytes)]);
    }

    fn ensure_visible(&mut self) {
        let vis = self.vis.max(1);
        if self.cursor < self.top {
            self.top = self.cursor;
        } else if self.cursor >= self.top + vis {
            self.top = self.cursor + 1 - vis;
        }
    }

    /// Moves the cursor; with `extend` the selection spans from the anchor.
    fn move_to(&mut self, pos: usize, extend: bool, keep: bool) {
        if self.rows.is_empty() {
            return;
        }
        self.cursor = pos.min(self.rows.len() - 1);
        if extend {
            let (a, b) = (self.anchor.min(self.cursor), self.anchor.max(self.cursor));
            if !keep {
                self.sel.clear();
            }
            self.sel.extend(self.rows[a..=b].iter().copied());
        } else if !keep {
            self.sel.clear();
            self.sel.insert(self.rows[self.cursor]);
            self.anchor = self.cursor;
        }
        self.ensure_visible();
        self.refresh_status();
    }

    fn toggle(&mut self, pos: usize) {
        let Some(&id) = self.rows.get(pos) else {
            return;
        };
        if !self.sel.remove(&id) {
            self.sel.insert(id);
        }
        self.cursor = pos;
        self.anchor = pos;
        self.refresh_status();
    }

    fn select_all_ok(&mut self) {
        let ids: Vec<usize> = self
            .rows
            .iter()
            .copied()
            .filter(|&i| self.cands()[i].state == UndelState::Recoverable)
            .collect();
        self.sel = ids.into_iter().collect();
        self.refresh_status();
    }
}

fn state_index(s: UndelState) -> usize {
    match s {
        UndelState::Recoverable => 0,
        UndelState::Partial => 1,
        UndelState::MetadataOnly => 2,
    }
}

fn state_shape(s: UndelState) -> Shape {
    match s {
        UndelState::Recoverable => Shape::Ok,
        UndelState::Partial => Shape::Warn,
        UndelState::MetadataOnly => Shape::Err,
    }
}

/// The note under the title: what the window does, and what the search saw.
fn make_note(scan: &UndelScan) -> String {
    let mut s = format!("{} {}", appwin::tr("recover.readonly_note"), appwin::tr("recover.partial_note"));
    if let Some(j) = &scan.scan.journal {
        s.push(' ');
        s.push_str(&say("recover.journal_info", &[&j.transactions]));
    }
    if let Some(w) = scan.scan.warnings.first() {
        s.push(' ');
        s.push_str(w);
    }
    s
}

fn show_list(scan: UndelScan, texts: UndelTexts) {
    let scan = Arc::new(scan);
    let list = &scan.scan.candidates;
    let lname: Vec<String> = list.iter().map(|c| c.name.to_lowercase()).collect();
    let ldir: Vec<String> = list
        .iter()
        .map(|c| c.dir.as_deref().unwrap_or("?").to_lowercase())
        .collect();
    let note = make_note(&scan);
    theme::tips_hide();
    let state = Box::new(RefCell::new(State {
        scan,
        texts,
        tx: Tx::load(),
        note,
        lname,
        ldir,
        rows: Vec::new(),
        sel: BTreeSet::new(),
        cursor: 0,
        anchor: 0,
        top: 0,
        sort_col: 5,
        sort_desc: false,
        filter: String::new(),
        edit: null_mut(),
        status: String::new(),
        list: RECT::default(),
        head: RECT::default(),
        track: RECT::default(),
        cols: [0; 7],
        vis: 10,
        btns: Vec::new(),
        hot: None,
        drag: false,
        done: false,
    }));
    state.borrow_mut().rebuild();
    // SAFETY: the window reads `state` only while it is alive: the pointer is
    // cleared and the window destroyed before this function returns.
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = w(CLASS);
        shell::ensure_class(CLASS, Some(proc));
        let owner = appwin::main_hwnd();
        let title = w(&state.borrow().tx.title);
        let hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            title.as_ptr(),
            POPUP_CAPTION | WS_CLIPCHILDREN,
            0,
            0,
            theme::s(980),
            theme::s(660),
            owner,
            null_mut(),
            hinst,
            null_mut(),
        );
        if hwnd.is_null() {
            return;
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, &*state as *const RefCell<State> as isize);
        let edit = shell::create_edit(hwnd, ID_FILTER, "", 0);
        let cue = w(&state.borrow().tx.filter);
        SendMessageW(edit, 0x1501 /* EM_SETCUEBANNER */, 1, cue.as_ptr() as isize);
        state.borrow_mut().edit = edit;
        shell::place_centered(hwnd, owner, theme::s(980), theme::s(660));
        let mut rc = RECT::default();
        GetClientRect(hwnd, &mut rc);
        let fb = filter_box(&rc);
        MoveWindow(
            edit,
            fb.left + theme::s(10),
            fb.top + theme::s(7),
            fb.right - fb.left - theme::s(20),
            theme::s(18),
            1,
        );
        LIST.store(hwnd as usize, Relaxed);
        shell::run_modal(
            hwnd,
            owner,
            hwnd,
            || !state.borrow().done,
            |m| {
                // Keys of the filter box that belong to the list.
                if m.hwnd == edit && m.message == WM_KEYDOWN {
                    match m.wParam as u16 {
                        0x26 | 0x28 | 0x21 | 0x22 => {
                            SetFocus(hwnd);
                            SendMessageW(hwnd, WM_KEYDOWN, m.wParam, m.lParam);
                            return true;
                        }
                        0x0D | 0x1B => {
                            SendMessageW(hwnd, WM_KEYDOWN, m.wParam, m.lParam);
                            return true;
                        }
                        0x09 => {
                            SetFocus(hwnd);
                            return true;
                        }
                        _ => {}
                    }
                }
                false
            },
        );
        LIST.store(0, Relaxed);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        DestroyWindow(hwnd);
    }
}

/// The box of the filter (client coordinates).
fn filter_box(rc: &RECT) -> RECT {
    let top = theme::s(98);
    RECT { left: theme::s(16), top, right: theme::s(16) + theme::s(300).min(rc.right / 2), bottom: top + theme::s(32) }
}

fn edit_text(edit: HWND) -> String {
    // SAFETY: a buffer of the size asked for.
    unsafe {
        let n = GetWindowTextLengthW(edit).clamp(0, 4096) as usize;
        let mut buf = vec![0u16; n + 2];
        let got = GetWindowTextW(edit, buf.as_mut_ptr(), buf.len() as i32);
        String::from_utf16_lossy(&buf[..got.max(0) as usize])
    }
}

fn paint(hwnd: HWND, state: &RefCell<State>) {
    shell::paint_page(hwnd, |dc, g, pal, f, rc| {
        let mut st = state.borrow_mut();
        let pad = theme::s(16);
        theme::text(dc, &st.tx.title, &RECT { left: pad, top: theme::s(12), right: rc.right - pad, bottom: theme::s(42) }, f.name, pal.ink, 0);
        let nh = theme::s(46);
        theme::paragraph(dc, &st.note, &RECT { left: pad, top: theme::s(46), right: rc.right - pad, bottom: theme::s(46) + nh }, f.small, pal.dim);
        // Filter box and the count.
        let fb = filter_box(&rc);
        // SAFETY: asking the focus window.
        let focus = unsafe { GetFocus() } == st.edit;
        g.round(&fb, theme::s(6), Some(pal.card), Some(if focus { pal.accent } else { pal.line }));
        let shown = sub(&st.tx.count, &[st.rows.len().to_string(), st.cands().len().to_string()]);
        theme::text(dc, &shown, &RECT { left: fb.right + theme::s(12), top: fb.top, right: rc.right - pad, bottom: fb.bottom }, f.body, pal.dim, 2);
        // Header.
        let head = RECT { left: pad, top: theme::s(142), right: rc.right - pad, bottom: theme::s(142) + theme::s(26) };
        let scroll_w = theme::s(10);
        let body_w = head.right - head.left - scroll_w;
        let mut cols = [head.left; 7];
        let mut acc = 0;
        for (i, p) in COLS.iter().enumerate() {
            acc += p;
            cols[i + 1] = head.left + body_w * acc / 100;
        }
        cols[6] = head.left + body_w;
        theme::fill(dc, &head, pal.head);
        for i in 0..6 {
            let mut label = st.tx.cols[i].clone();
            if st.sort_col == i {
                label.push_str(if st.sort_desc { " \u{25BC}" } else { " \u{25B2}" });
            }
            let r = RECT { left: cols[i] + theme::s(8), top: head.top, right: cols[i + 1] - theme::s(8), bottom: head.bottom };
            theme::text(dc, &label, &r, f.semi, pal.dim, if i == 2 { 2 } else { 0 });
        }
        // Buttons.
        let (bh, gap) = (theme::s(34), theme::s(8));
        let labels = [
            (st.tx.btn_all_ok.clone(), theme::Kind::Secondary, true),
            (st.tx.btn_clear.clone(), theme::Kind::Secondary, !st.sel.is_empty()),
            (st.tx.btn_recover.clone(), theme::Kind::Primary, !st.sel.is_empty() && !COPYING.load(Relaxed)),
            (st.tx.btn_close.clone(), theme::Kind::Secondary, true),
        ];
        let mut right = rc.right - pad;
        let mut btns = vec![RECT::default(); 4];
        for i in (0..4).rev() {
            let wd = (theme::measure(dc, &labels[i].0, f.body, None).0 + theme::s(36)).max(theme::s(100));
            btns[i] = RECT { left: right - wd, top: rc.bottom - theme::s(14) - bh, right, bottom: rc.bottom - theme::s(14) };
            right -= wd + gap;
        }
        for i in 0..4 {
            theme::button(
                dc,
                &g,
                &pal,
                &f,
                &btns[i],
                &labels[i].0,
                labels[i].1,
                theme::BtnState { hot: st.hot == Some(i), focus: false, enabled: labels[i].2 },
            );
        }
        theme::text(
            dc,
            &st.status,
            &RECT { left: pad, top: btns[0].top, right: btns[0].left - gap, bottom: btns[0].bottom },
            f.body,
            pal.ink,
            0,
        );
        // Detail of the row under the cursor.
        let detail = RECT { left: pad, top: btns[0].top - theme::s(10) - theme::s(76), right: rc.right - pad, bottom: btns[0].top - theme::s(10) };
        let list = RECT { left: pad, top: head.bottom, right: rc.right - pad, bottom: detail.top - theme::s(8) };
        g.round(&list, theme::s(4), Some(pal.card), Some(pal.line));
        let vis = ((list.bottom - list.top) / row_h()).max(1) as usize;
        st.vis = vis;
        st.top = st.top.min(st.rows.len().saturating_sub(vis));
        for i in 0..vis {
            let Some(&id) = st.rows.get(st.top + i) else {
                break;
            };
            let c = &st.cands()[id];
            let r = RECT { left: list.left + 1, top: list.top + 1 + i as i32 * row_h(), right: list.right - 1, bottom: list.top + 1 + (i as i32 + 1) * row_h() };
            let picked = st.sel.contains(&id);
            if picked {
                g.round(&RECT { right: r.right - scroll_w, ..r }, theme::s(4), Some(pal.accent_tint), None);
            }
            if st.top + i == st.cursor {
                g.round(&RECT { right: r.right - scroll_w, ..r }, theme::s(4), None, Some(pal.accent));
            }
            let ink = if c.state == UndelState::MetadataOnly { pal.dim } else { pal.ink };
            let cell = |k: usize| RECT { left: cols[k] + theme::s(8), top: r.top, right: cols[k + 1] - theme::s(8), bottom: r.bottom };
            let name = if c.kind == UndelKind::Folder { format!("{}/", c.name) } else { c.name.clone() };
            theme::text(dc, &name, &cell(0), f.body, ink, 0);
            theme::text_path(dc, c.dir.as_deref().map(|d| if d.is_empty() { "/" } else { d }).unwrap_or("?"), &cell(1), f.body, pal.dim);
            if c.kind == UndelKind::File {
                theme::text(dc, &human_bytes(c.size), &cell(2), f.body, ink, 2);
            }
            let when = if c.dtime == 0 { st.tx.unknown_time.clone() } else { undel_time(c.dtime) };
            theme::text(dc, &when, &cell(3), f.body, ink, 0);
            theme::text(dc, &format!("{}:{}", c.uid, c.gid), &cell(4), f.body, pal.dim, 0);
            let sc = cell(5);
            let wd = draw::badge(dc, &g, &pal, state_shape(c.state), &st.tx.state[state_index(c.state)], sc.right, (r.top + r.bottom) / 2);
            if c.state != UndelState::MetadataOnly {
                theme::text(
                    dc,
                    &format!("{}%", c.confidence),
                    &RECT { right: sc.right - wd - theme::s(8), ..sc },
                    f.small,
                    pal.dim,
                    2,
                );
            }
        }
        // Scrollbar.
        let track = RECT { left: list.right - scroll_w - 1, top: list.top + 1, right: list.right - 1, bottom: list.bottom - 1 };
        if st.rows.len() > vis {
            let th = track.bottom - track.top;
            let thumb_h = (th * vis as i32 / st.rows.len() as i32).max(theme::s(24));
            let span = (st.rows.len() - vis) as i32;
            let y = track.top + (th - thumb_h) * st.top as i32 / span.max(1);
            g.round(&RECT { left: track.left + 2, top: y, right: track.right - 2, bottom: y + thumb_h }, theme::s(3), Some(pal.btn_line), None);
        }
        // The text under the list.
        if let Some(&id) = st.rows.get(st.cursor) {
            let c = &st.cands()[id];
            let kind = if c.kind == UndelKind::Folder { format!(" ({})", st.tx.folder_word) } else { String::new() };
            theme::text(
                dc,
                &format!("{}{} \u{2014} {}", c.full_path(), kind, st.tx.tips[state_index(c.state)]),
                &RECT { bottom: detail.top + theme::s(22), ..detail },
                f.body,
                pal.ink,
                0,
            );
            let origin = match c.origin {
                UndelOrigin::InodeTable => &st.tx.origin[0],
                UndelOrigin::Journal => &st.tx.origin[1],
                UndelOrigin::FastCommit => &st.tx.origin[2],
            };
            let mut line = format!("#{}  {}  {}", c.ino, origin, sub(&st.tx.conf, &[c.confidence.to_string()]));
            if c.blocks_lost > 0 {
                line.push_str("  ");
                line.push_str(&sub(&st.tx.blocks, &[c.blocks_lost.to_string(), c.blocks_total.to_string()]));
            }
            for (bit, text) in &st.tx.notes {
                if c.has_note(*bit) {
                    line.push_str("  ");
                    line.push_str(text);
                }
            }
            theme::paragraph(dc, &line, &RECT { top: detail.top + theme::s(24), ..detail }, f.small, pal.dim);
        }
        st.list = list;
        st.head = head;
        st.track = track;
        st.cols = cols;
        st.btns = btns;
    });
}

/// Starts the copy of the selected entries.
fn recover(hwnd: HWND, state: &RefCell<State>) {
    if COPYING.load(Relaxed) {
        return;
    }
    let (ids, scan, texts, pick, none, busy) = {
        let st = state.borrow();
        (
            st.sel.iter().copied().collect::<Vec<usize>>(),
            st.scan.clone(),
            st.texts.clone(),
            st.tx.pick_folder.clone(),
            st.tx.need_select.clone(),
            st.tx.busy.clone(),
        )
    };
    if ids.is_empty() {
        msgbox::info(Shape::Info, &none);
        return;
    }
    if appwin::is_busy() || appwin::is_working() {
        msgbox::info(Shape::Info, &busy);
        return;
    }
    let Some(dest) = shell::pick_folder(&pick) else {
        return;
    };
    COPYING.store(true, Relaxed);
    let shared = progress::begin(Kind::Recover);
    // SAFETY: our own window; it is enabled again by `finished`.
    unsafe {
        EnableWindow(hwnd, 0);
    }
    std::thread::spawn(move || {
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_undelete_extract(&scan, &ids, &dest, &shared, &texts)
        }));
        let result = match ran {
            Ok(r) => r,
            Err(_) => Err(rawfscore::fs_core::FsError::Unsupported(appwin::tr("ui.err_internal"))),
        };
        appwin::with_app(|app| app.finish_undelete_extract(&dest, &result));
        let summary = match &result {
            Ok(r) if r.cancelled => (Shape::Info, say("recover.log_extract_cancel", &[&r.files])),
            Ok(r) => {
                let mut text = say("recover.done", &[&r.files, &dest]);
                if r.partial > 0 || r.skipped > 0 {
                    text.push_str(&say("recover.done_more", &[&r.partial, &r.skipped]));
                }
                let mut shape = if r.partial > 0 { Shape::Warn } else { Shape::Ok };
                if r.failed > 0 {
                    let why = r.first_error.clone().unwrap_or_default();
                    text.push('\n');
                    text.push_str(&say("recover.failed", &[&r.failed, &why]));
                    shape = Shape::Err;
                }
                (shape, text)
            }
            Err(e) => (Shape::Err, say("recover.log_extract_err", &[e])),
        };
        *lock(&SUMMARY) = Some(summary);
        // SAFETY: posting to our own main window.
        unsafe {
            PostMessageW(appwin::main_hwnd(), WM_UNDEL_READY, 1, 0);
        }
    });
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<State>;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    let state = &*ptr;
    let redraw = || {
        InvalidateRect(hwnd, std::ptr::null(), 0);
    };
    let press = |i: usize| match i {
        0 => {
            state.borrow_mut().select_all_ok();
            redraw();
        }
        1 => {
            let mut st = state.borrow_mut();
            st.sel.clear();
            st.refresh_status();
            drop(st);
            redraw();
        }
        2 => recover(hwnd, state),
        _ => state.borrow_mut().done = true,
    };
    let set_top = |y: i32| {
        let mut st = state.borrow_mut();
        let th = (st.track.bottom - st.track.top).max(1);
        let span = st.rows.len().saturating_sub(st.vis);
        st.top = ((y - st.track.top).clamp(0, th) as usize * span / th as usize).min(span);
    };
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint(hwnd, state);
            0
        }
        WM_CLOSE => {
            if !COPYING.load(Relaxed) {
                state.borrow_mut().done = true;
            }
            0
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
            let pal = theme::Pal::get();
            shell::control_colors(wp as HDC, &pal, pal.ink) as LRESULT
        }
        WM_COMMAND => {
            let code = (wp >> 16) & 0xffff;
            if code == EN_CHANGE {
                let edit = state.borrow().edit;
                let text = edit_text(edit);
                let mut st = state.borrow_mut();
                st.filter = text;
                st.top = 0;
                st.cursor = 0;
                st.anchor = 0;
                st.rebuild();
                drop(st);
                redraw();
            } else if code == EN_SETFOCUS || code == EN_KILLFOCUS {
                redraw();
            }
            0
        }
        WM_KEYDOWN => {
            theme::note_input(msg, wp);
            let shift = GetKeyState(0x10) < 0;
            let ctrl = GetKeyState(0x11) < 0;
            let (cur, n, vis) = {
                let st = state.borrow();
                (st.cursor, st.rows.len(), st.vis.max(1))
            };
            let go = |pos: usize| {
                state.borrow_mut().move_to(pos, shift, ctrl && !shift);
                redraw();
            };
            match wp as u16 {
                0x1B => state.borrow_mut().done = !COPYING.load(Relaxed),
                0x0D => recover(hwnd, state),
                0x26 => go(cur.saturating_sub(1)),
                0x28 => go(cur + 1),
                0x21 => go(cur.saturating_sub(vis)),
                0x22 => go(cur + vis),
                0x24 => go(0),
                0x23 => go(n.saturating_sub(1)),
                0x20 => {
                    state.borrow_mut().toggle(cur);
                    redraw();
                }
                0x41 if ctrl => {
                    let mut st = state.borrow_mut();
                    let all: Vec<usize> = st.rows.clone();
                    st.sel.extend(all);
                    st.refresh_status();
                    drop(st);
                    redraw();
                }
                0x09 => {
                    let edit = state.borrow().edit;
                    SetFocus(edit);
                }
                _ => {}
            }
            0
        }
        WM_MOUSEWHEEL => {
            let notches = (wp >> 16) as i16 as i32 / 120;
            let mut st = state.borrow_mut();
            let span = st.rows.len().saturating_sub(st.vis);
            st.top = (st.top as i32 - notches * 3).clamp(0, span as i32) as usize;
            drop(st);
            redraw();
            0
        }
        WM_LBUTTONDOWN => {
            theme::note_input(msg, wp);
            SetFocus(hwnd);
            let (x, y) = xy(lp);
            let (btn, in_track, in_head, in_list) = {
                let st = state.borrow();
                (
                    st.btns.iter().position(|r| inside(r, x, y)),
                    inside(&st.track, x, y) && st.rows.len() > st.vis,
                    inside(&st.head, x, y),
                    inside(&st.list, x, y),
                )
            };
            if let Some(i) = btn {
                let enabled = {
                    let st = state.borrow();
                    match i {
                        1 | 2 => !st.sel.is_empty(),
                        _ => true,
                    }
                };
                if enabled {
                    press(i);
                }
            } else if in_track {
                state.borrow_mut().drag = true;
                SetCapture(hwnd);
                set_top(y);
                redraw();
            } else if in_head {
                let mut st = state.borrow_mut();
                if let Some(c) = (0..6).find(|&c| x >= st.cols[c] && x < st.cols[c + 1]) {
                    if st.sort_col == c {
                        st.sort_desc = !st.sort_desc;
                    } else {
                        st.sort_col = c;
                        st.sort_desc = false;
                    }
                    st.rebuild();
                }
                drop(st);
                redraw();
            } else if in_list {
                let ctrl = GetKeyState(0x11) < 0;
                let shift = GetKeyState(0x10) < 0;
                let mut st = state.borrow_mut();
                let pos = st.top + ((y - st.list.top - 1).max(0) / row_h()) as usize;
                if pos < st.rows.len() && ((y - st.list.top - 1) / row_h()) < st.vis as i32 {
                    if shift {
                        st.move_to(pos, true, ctrl);
                    } else if ctrl {
                        st.toggle(pos);
                    } else {
                        st.move_to(pos, false, false);
                    }
                }
                drop(st);
                redraw();
            }
            0
        }
        WM_LBUTTONUP => {
            if state.borrow().drag {
                state.borrow_mut().drag = false;
                ReleaseCapture();
            }
            0
        }
        WM_MOUSEMOVE => {
            let (x, y) = xy(lp);
            if state.borrow().drag {
                set_top(y);
                redraw();
                return 0;
            }
            let h = state.borrow().btns.iter().position(|r| inside(r, x, y));
            if state.borrow().hot != h {
                state.borrow_mut().hot = h;
                redraw();
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
