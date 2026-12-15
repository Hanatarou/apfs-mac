//! The progress window of long operations, in the program's own form: what is
//! being handled, a bar, the figures and Cancel. It only appears when the
//! operation takes a moment, and the main window is disabled while it is up.
use crate::appwin;
use crate::shell;
use crate::theme;
use crate::util::{inside, w, xy, POPUP_CAPTION};
use core::cell::RefCell;
use core::ptr::null_mut;
use rawfscore::app::Progress;
use rawfscore::disk::DEVICE_WRITTEN;
use rawfscore::fs_core::human_bytes;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const CLASS: &str = "RawFSManagerProgress";
/// The timer of the main window that drives the progress.
pub const TIMER: usize = 1;
/// Shorter operations show no window.
const DELAY: Duration = Duration::from_millis(400);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Import,
    ImportOne,
    Mkdir,
    Delete,
    Verify,
    /// Searching for or copying out deleted files (read only).
    Recover,
    Extract,
    /// Rename, links, permissions, attributes.
    Change,
    /// What Explorer is copying out of the volume after a drop. Shown beside
    /// the main window, which stays usable.
    DragOut,
    /// Opening a disk or an image.
    Open,
    /// Copying a volume or a disk into an image file.
    Image,
}

impl Kind {
    fn title_key(self) -> &'static str {
        match self {
            Kind::Import | Kind::ImportOne => "ui.prog_import",
            Kind::Mkdir => "ui.prog_mkdir",
            Kind::Delete => "ui.prog_delete",
            Kind::Verify => "ui.prog_verify",
            Kind::Extract => "ui.extracting",
            Kind::Recover => "recover.progress",
            Kind::Change => "ui.prog_change",
            Kind::DragOut => "ui.prog_dragout",
            Kind::Open => "ui.prog_open",
            Kind::Image => "img_lock.prog_title",
        }
    }

    /// Whether there is a point between two steps to stop at.
    fn cancelable(self) -> bool {
        self == Kind::Recover
            || matches!(
                self,
                Kind::Import | Kind::Verify | Kind::Extract | Kind::DragOut | Kind::Image
            )
    }

    fn writes(self) -> bool {
        matches!(
            self,
            Kind::Import | Kind::ImportOne | Kind::Mkdir | Kind::Delete | Kind::Change
        )
    }
}

struct Active {
    kind: Kind,
    progress: Arc<Progress>,
    since: Instant,
    /// The device counter at the start.
    mark: u64,
    window: usize,
    owner_was_disabled: bool,
}

static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

/// True while the worker waits for an answer from the user: the progress
/// window stays out of the way of the question.
static ASKING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Runs `ask` (a question put to the user, such as a name conflict) with the
/// progress window hidden or not yet due, and counting the time again after.
pub fn while_asking<T>(ask: impl FnOnce() -> T) -> T {
    ASKING.store(true, Relaxed);
    let window = lock().as_ref().map_or(0, |a| a.window);
    if window != 0 {
        // SAFETY: our own window.
        unsafe { ShowWindow(window as HWND, SW_HIDE) };
    }
    let answer = ask();
    ASKING.store(false, Relaxed);
    if let Some(a) = lock().as_mut() {
        if a.window == 0 {
            a.since = Instant::now();
        }
    }
    if window != 0 {
        // SAFETY: our own window.
        unsafe { ShowWindow(window as HWND, SW_SHOWNA) };
    }
    answer
}

/// The texts, read once so painting never waits for the application state.
struct Texts {
    title: String,
    files: String,
    data: String,
    written: String,
    speed: String,
    elapsed: String,
    left: String,
    cancel: String,
    cancelling: String,
    note: String,
    /// The unreadable sectors of a disk image copy.
    bad: String,
    /// The title while the image is read back.
    verify_title: String,
}

thread_local! {
    static TEXTS: RefCell<Option<Texts>> = const { RefCell::new(None) };
    static BUTTON: RefCell<(RECT, bool)> = const {
        RefCell::new((RECT { left: 0, top: 0, right: 0, bottom: 0 }, false))
    };
}

fn lock() -> MutexGuard<'static, Option<Active>> {
    ACTIVE.lock().unwrap_or_else(|e| e.into_inner())
}

/// True while a long operation runs, with or without its window.
pub fn active() -> bool {
    lock().is_some()
}

/// Registers an operation. Call on the GUI thread, and `end` when it is over.
pub fn begin(kind: Kind) -> Arc<Progress> {
    let progress = Arc::new(Progress::default());
    begin_shared(kind, progress.clone());
    progress
}

/// True while the operation of this kind is registered.
pub fn active_is(kind: Kind) -> bool {
    matches!(lock().as_ref(), Some(a) if a.kind == kind)
}

/// Ends the operation only if it is of this kind.
pub fn end_if(kind: Kind) {
    if active_is(kind) {
        end();
    }
}

/// Registers an operation whose progress is kept by someone else.
pub fn begin_shared(kind: Kind, progress: Arc<Progress>) {
    *lock() = Some(Active {
        kind,
        progress: progress.clone(),
        since: Instant::now(),
        mark: DEVICE_WRITTEN.load(Relaxed),
        window: 0,
        owner_was_disabled: false,
    });
    // SAFETY: a timer of our own main window.
    unsafe { SetTimer(appwin::main_hwnd(), TIMER, 150, None) };
}

pub fn cancel() {
    if let Some(a) = lock().as_ref() {
        if a.kind.cancelable() {
            a.progress.cancel.store(true, Relaxed);
        }
    }
}

/// Opens the window when it is due and repaints it.
pub fn tick() {
    if ASKING.load(Relaxed) {
        return;
    }
    let (window, due) = match lock().as_ref() {
        Some(a) => (a.window, a.since.elapsed() >= DELAY),
        None => return,
    };
    if window != 0 {
        // SAFETY: our own window.
        unsafe { InvalidateRect(window as HWND, std::ptr::null(), 0) };
    } else if due {
        open();
    }
}

/// Closes the window and gives the main window back.
pub fn end() {
    let gone = lock().take();
    // SAFETY: our own timer and windows. The owner is enabled before the
    // popup is destroyed, so the focus returns to it.
    unsafe {
        KillTimer(appwin::main_hwnd(), TIMER);
        if let Some(a) = gone {
            if a.window != 0 {
                if !a.owner_was_disabled {
                    EnableWindow(appwin::main_hwnd(), 1);
                    SetForegroundWindow(appwin::main_hwnd());
                }
                DestroyWindow(a.window as HWND);
            }
        }
    }
}

fn open() {
    let kind = match lock().as_ref() {
        Some(a) if a.window == 0 => a.kind,
        _ => return,
    };
    let texts = appwin::with_app(|app| {
        let t = |k: &str| app.lang.tr(k);
        Texts {
            title: t(kind.title_key()),
            files: t("ui.prog_files"),
            data: t("ui.prog_data"),
            written: t("ui.prog_written"),
            speed: t("ui.prog_speed"),
            elapsed: t("ui.prog_elapsed"),
            left: t("ui.prog_left"),
            cancel: t("label.cancel"),
            cancelling: t("ui.prog_cancelling"),
            note: t("ui.prog_note"),
            bad: t("img_lock.prog_bad"),
            verify_title: t("img_lock.prog_verify"),
        }
    });
    let title = texts.title.clone();
    TEXTS.with(|c| *c.borrow_mut() = Some(texts));
    theme::tips_hide();
    // SAFETY: a popup of our own class, owned by the main window.
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = w(CLASS);
        shell::ensure_class(CLASS, Some(proc));
        let owner = appwin::main_hwnd();
        // WS_POPUP | WS_CAPTION | WS_SYSMENU
        let hwnd = CreateWindowExW(
            0, // a normal caption: icon and thin close button
            cls.as_ptr(),
            w(&title).as_ptr(),
            POPUP_CAPTION,
            0,
            0,
            theme::s(480),
            theme::s(260),
            owner,
            null_mut(),
            hinst,
            null_mut(),
        );
        if hwnd.is_null() {
            return;
        }
        shell::place_centered(hwnd, owner, theme::s(480), theme::s(224));
        // The window of a drag copy leaves the main window usable: reading
        // the volume again is safe, and nothing may change it meanwhile.
        let was_disabled = kind == Kind::DragOut || EnableWindow(owner, 0) != 0;
        if let Some(act) = lock().as_mut() {
            act.window = hwnd as usize;
            act.owner_was_disabled = was_disabled;
        }
        ShowWindow(hwnd, 5 /* SW_SHOW */);
        SetFocus(hwnd);
    }
}

fn clock(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
    } else {
        format!("{:02}:{:02}", secs / 60, secs % 60)
    }
}

fn paint(hwnd: HWND) {
    let Some((kind, p, since, mark)) = lock()
        .as_ref()
        .map(|a| (a.kind, a.progress.clone(), a.since, a.mark))
    else {
        // SAFETY: validate, or WM_PAINT repeats for ever.
        unsafe { ValidateRect(hwnd, std::ptr::null()) };
        return;
    };
    shell::paint_page(hwnd, |dc, g, pal, f, rc| {
    TEXTS.with(|t| {
        let t = t.borrow();
        let Some(t) = t.as_ref() else { return };
        let (x0, x1) = (theme::s(20), rc.right - theme::s(20));
        let line = |y: i32, l: i32, r: i32| RECT {
            left: l,
            top: y,
            right: r,
            bottom: y + theme::s(20),
        };
        let reading_back = kind == Kind::Image && rawfscore::imaging::PHASE.load(Relaxed) == 1;
        theme::text(
            dc,
            if reading_back { &t.verify_title } else { &t.title },
            &line(theme::s(14), x0, x1),
            f.semi,
            pal.ink,
            0,
        );
        theme::text_path(
            dc,
            &p.current(),
            &line(theme::s(38), x0, x1),
            f.body,
            pal.dim,
        );

        let done = p.bytes_done();
        let total = p.total.load(Relaxed);
        let secs = since.elapsed().as_secs_f64();
        let track = RECT {
            left: x0,
            top: theme::s(68),
            right: x1,
            bottom: theme::s(76),
        };
        theme::fill(dc, &track, pal.line);
        let mut bar = track;
        let width = (track.right - track.left) as i64;
        let percent =
            (total > 0).then(|| (done.min(total) as u128 * 100 / total as u128) as i64);
        match percent {
            Some(pc) => bar.right = track.left + (width * pc / 100) as i32,
            None => {
                // Unknown length: a block that runs along the track.
                let block = width / 4;
                let at = (since.elapsed().as_millis() as i64 / 4) % (width + block) - block;
                bar.left = track.left + at.max(0) as i32;
                bar.right = track.left + (at + block).min(width) as i32;
            }
        }
        theme::fill(dc, &bar, pal.accent);

        let mid = (x0 + x1) / 2;
        let figure = |col: i32, row: i32, label: &str, value: String| {
            let (l, r) = if col == 0 {
                (x0, mid - theme::s(8))
            } else {
                (mid + theme::s(8), x1)
            };
            let r = line(theme::s(86) + row * theme::s(22), l, r);
            theme::text(dc, &format!("{label}: {value}"), &r, f.small, pal.ink, 0);
        };
        let files_total = p.files_total.load(Relaxed);
        if files_total > 0 {
            let n = format!("{} / {files_total}", p.files_done.load(Relaxed));
            figure(0, 0, &t.files, n);
        }
        if total > 0 {
            let n = format!(
                "{} / {} ({}%)",
                human_bytes(done.min(total)),
                human_bytes(total),
                percent.unwrap_or(0)
            );
            figure(1, 0, &t.data, n);
            let speed = if secs > 0.5 { done as f64 / secs } else { 0.0 };
            if speed >= 1.0 {
                figure(0, 1, &t.speed, format!("{}/s", human_bytes(speed as u64)));
                let left = (total.saturating_sub(done) as f64 / speed) as u64;
                figure(1, 2, &t.left, clock(left));
            }
        } else if kind.writes() {
            let n = DEVICE_WRITTEN.load(Relaxed).saturating_sub(mark);
            figure(1, 0, &t.written, human_bytes(n));
        }
        figure(0, 2, &t.elapsed, clock(secs as u64));
        if kind == Kind::Image {
            let n = rawfscore::imaging::BAD_SECTORS.load(Relaxed);
            figure(1, 1, &t.bad, n.to_string());
        }

        let stopping = p.cancel.load(Relaxed);
        if kind == Kind::Import {
            let r = line(theme::s(156), x0, x1);
            theme::text(dc, &t.note, &r, f.small, pal.dim, 0);
        }
        let label = if stopping { &t.cancelling } else { &t.cancel };
        let button = RECT {
            left: rc.right - theme::s(156),
            top: rc.bottom - theme::s(44),
            right: rc.right - theme::s(16),
            bottom: rc.bottom - theme::s(12),
        };
        let enabled = kind.cancelable() && !stopping;
        theme::button(
            dc,
            &g,
            &pal,
            &f,
            &button,
            label,
            theme::Kind::Secondary,
            theme::BtnState {
                hot: false,
                focus: enabled,
                enabled,
            },
        );
        BUTTON.with(|b| *b.borrow_mut() = (button, enabled));
    });
            });
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint(hwnd);
            0
        }
        // The window goes away when the work does; closing it only cancels.
        WM_CLOSE => {
            cancel();
            0
        }
        WM_KEYDOWN => {
            if theme::note_input(msg, wp) {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            if matches!(wp as u16, 0x1B | 0x0D | 0x20) {
                cancel();
            }
            0
        }
        WM_LBUTTONDOWN => {
            theme::note_input(msg, wp);
            let (x, y) = xy(lp);
            let (r, enabled) = BUTTON.with(|b| *b.borrow());
            if enabled && inside(&r, x, y) {
                cancel();
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_MOUSEMOVE => {
            let (x, y) = xy(lp);
            theme::tips_hover(hwnd, x, y);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
