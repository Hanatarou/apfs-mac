//! The main window: header, one body (start page, file list with optional
//! preview and log, or a settings/help page) and the status bar. It runs the
//! background worker and the extraction thread and answers the commands.
use crate::dialogs;
use crate::logcard;
use crate::menu::{self, Item};
use crate::pagescard;
use crate::permdialog;
use crate::previewcard;
use crate::progress;
use crate::shell;
use crate::start;
use crate::theme::{self, Pal};
use crate::topbar;
use crate::util::{lo, w};
use core::ptr::null_mut;
use rawfscore::app::TaskOp;
use rawfscore::fs_engine::DatasetKind;
use rawfscore::{APP_NAME, APP_VERSION, App, LogKind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

/// Timer that keeps the hold on a volume with mmp while the program is idle.
const KEEP_TIMER: usize = 0x4D4D;
/// Timer that looks for saved files of the editing sessions.
const EDIT_TIMER: usize = 0x4D4E;
/// A working copy is extracted and can be opened.
const WM_EDIT_OPEN: u32 = WM_APP + 60;
/// Working copies waiting to be opened by the window thread.
static EDIT_OPEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

pub const WM_JOB_DONE: u32 = WM_APP + 1;
const WM_EXTRACT_DONE: u32 = WM_APP + 2;
/// A disk image copy is over (its summary waits in `IMAGE_RESULT`).
const WM_IMAGE_DONE: u32 = WM_APP + 62;
/// How the last disk image ended: (shape, text) for the message box.
static IMAGE_RESULT: Mutex<Option<(crate::draw::Shape, String)>> = Mutex::new(None);
/// A folder count is ready.
pub const WM_DIRSTAT: u32 = WM_APP + 3;
/// A `Task` of the worker is over.
const WM_TASK_DONE: u32 = WM_APP + 4;
/// The worker needs the user's answer to a name conflict (`lparam` is a
/// `Box<(Conflict, Sender<Reply>)>`).
const WM_ASK_CONFLICT: u32 = WM_APP + 6;
/// The volume that was just opened has locked parts: ask for their keys.
const WM_ASK_KEYS: u32 = WM_APP + 7;
/// An XFS volume with a realtime section: asks for the device.
const WM_ASK_RT: u32 = WM_APP + 31;
/// A drag started or finished copying, or logged something.
pub const WM_DRAG_STATE: u32 = WM_APP + 5;
/// Something was dropped on a window of the program (`dropin`): the drop
/// itself has returned, what it carried is handled here.
pub const WM_DROP_IN: u32 = WM_APP + 80;

/// Child window ids.
const ID_TOP: i32 = 100;
const ID_START: i32 = 101;
const ID_FILES: i32 = 103;
const ID_PREVIEW: i32 = 104;
const ID_LOG: i32 = 105;
const ID_STATUS: i32 = 106;
const ID_PAGES: i32 = 107;

/// Commands (menu picks, accelerators, painted buttons).
pub const CMD_OPEN_IMAGE: u16 = 1001;
pub const CMD_REFRESH_DISKS: u16 = 1002;
pub const CMD_REOPEN: u16 = 1003;
pub const CMD_VERIFY: u16 = 1004;
pub const CMD_EXTRACT: u16 = 1010;
pub const CMD_IMPORT: u16 = 1011;
pub const CMD_NEWFOLDER: u16 = 1012;
pub const CMD_DELETE: u16 = 1013;
pub const CMD_EXIT: u16 = 1014;
pub const CMD_CLOSE_VOLUME: u16 = 1022;
pub const CMD_ELEVATE: u16 = 1023;
pub const CMD_TOGGLE_LOG: u16 = 1025;
pub const CMD_TOGGLE_PREVIEW: u16 = 1026;
pub const CMD_TOGGLE_WRITE: u16 = 1027;
pub const CMD_TOGGLE_DIRTY: u16 = 1028;
pub const CMD_THEME_SYSTEM: u16 = 1030;
pub const CMD_THEME_LIGHT: u16 = 1031;
pub const CMD_THEME_DARK: u16 = 1032;
pub const CMD_BACK: u16 = 1033;
pub const CMD_OPEN_PATH: u16 = 1034;
pub const CMD_RENAME: u16 = 1035;
pub const CMD_OPEN_LOGS: u16 = 1036;
pub const CMD_PROPERTIES: u16 = 1037;
pub const CMD_EDIT: u16 = 1090;
pub const CMD_HELP: u16 = 1038;
pub const CMD_VOLUME_INFO: u16 = 1039;
/// Create a disk image of a volume, a disk or a file.
pub const CMD_CREATE_IMAGE: u16 = 1040;
pub const CMD_RECOVER: u16 = 1120;

/// Title keys of the pages; pagescard draws every index but the first.
pub const PAGES: [&str; 3] = ["page.explorer", "page.help", "page.about"];

/// The Help page and the About page.
pub const HELP_PAGE: usize = 1;
pub const ABOUT_PAGE: usize = 2;

/// The page that opens with the program.
pub const HOME_PAGE: usize = 0;

// The application state, shared with the worker thread.
static APP: OnceLock<Mutex<App>> = OnceLock::new();
static BUSY: AtomicBool = AtomicBool::new(false);

/// The main window handle.
static MAIN: AtomicUsize = AtomicUsize::new(0);

pub fn main_hwnd() -> HWND {
    MAIN.load(Relaxed) as HWND
}

/// Runs `f` with the application state locked. Only the GUI thread and the
/// worker use this, never both at the same time (the worker signals BUSY and
/// the UI reads results after WM_JOB_DONE).
pub fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> R {
    let m = APP.get().expect("app not started");
    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
    f(&mut g)
}

/// One localized string from outside a window procedure.
pub fn tr(key: &str) -> String {
    with_app(|app| app.lang.tr(key))
}

/// True while a job runs on the worker.
pub fn is_busy() -> bool {
    BUSY.load(Relaxed)
}

// ---------------------------------------------------------------------------------------------------------------
// Background worker: open/list/preview/copy/delete run here
// ---------------------------------------------------------------------------------------------------------------

/// One blocking job of the worker.
pub enum Job {
    /// Opens (or re-opens) the current source path.
    Open,
    EnumDisks,
    Preview(usize),
    Import(String, String),
    /// Files and folders dropped on the window.
    ImportMany(Vec<String>),
    /// The same into a folder of the volume (a folder row).
    ImportTo(Vec<String>, String),
    /// Virtual files dropped by another program or instance.
    ImportVirtual(Box<rawfscore::app::VirtualImport>),
    Mkdir(String),
    /// Delete these entries of the folder on screen (by name).
    DeleteMany(Vec<String>),
    Verify,
    /// Rename, links, permissions, marks, attributes, comparison.
    Change(TaskOp),
}

type Queued = (Job, Option<Arc<rawfscore::app::Progress>>);
static JOBS_TX: OnceLock<std::sync::mpsc::Sender<Queued>> = OnceLock::new();

pub fn send_job(job: Job) {
    let kind = match &job {
        Job::Import(..) => Some(progress::Kind::ImportOne),
        Job::ImportMany(_) | Job::ImportTo(..) | Job::ImportVirtual(_) => {
            Some(progress::Kind::Import)
        }
        Job::Mkdir(_) => Some(progress::Kind::Mkdir),
        Job::DeleteMany(_) => Some(progress::Kind::Delete),
        Job::Verify => Some(progress::Kind::Verify),
        Job::Change(TaskOp::Compare(_) | TaskOp::VerifyMany(_)) => Some(progress::Kind::Verify),
        Job::Change(_) => Some(progress::Kind::Change),
        Job::Open => Some(progress::Kind::Open),
        Job::EnumDisks | Job::Preview(_) => None,
    };
    // One long operation at a time.
    if kind.is_some() && progress::active() {
        return;
    }
    // The volume is about to be written or reopened: the counts are stale and
    // no second reader should walk it meanwhile.
    if matches!(
        job,
        Job::Open
            | Job::Import(..)
            | Job::ImportMany(_)
            | Job::ImportTo(..)
            | Job::ImportVirtual(_)
            | Job::Mkdir(_)
            | Job::DeleteMany(_)
            | Job::Change(_)
    ) {
        crate::dirstat::invalidate();
    }
    if let Some(tx) = JOBS_TX.get() {
        let _ = tx.send((job, kind.map(progress::begin)));
        BUSY.store(true, Relaxed);
        status_refresh();
    }
}

fn spawn_worker() {
    let (tx, rx) = std::sync::mpsc::channel::<Queued>();
    let _ = JOBS_TX.set(tx);
    std::thread::spawn(move || {
        while let Ok((job, shared)) = rx.recv() {
            let op = match job {
                Job::Open => {
                    with_app(|app| app.open_source());
                    if !with_app(|app| app.locked_parts()).is_empty() {
                        // SAFETY: plain message to the main window.
                        unsafe { PostMessageW(main_hwnd(), WM_ASK_KEYS, 0, 0) };
                    } else if with_app(|app| app.needs_device()).is_some() {
                        // SAFETY: plain message to the main window.
                        unsafe { PostMessageW(main_hwnd(), WM_ASK_RT, 0, 0) };
                    }
                    None
                }
                Job::EnumDisks => {
                    with_app(|app| app.refresh_disks());
                    None
                }
                Job::Preview(i) => {
                    // A later click or another folder makes this one stale.
                    // The file is read without holding the state, so the
                    // window keeps answering.
                    if let Some(plan) = with_app(|app| app.preview_plan(i)) {
                        let shown = rawfscore::app::load_preview(&plan);
                        with_app(|app| app.apply_preview(&plan, shown));
                    }
                    None
                }
                Job::Import(local, name) => Some(TaskOp::Import { local, name }),
                Job::ImportMany(paths) => Some(TaskOp::ImportMany(paths)),
                Job::ImportTo(paths, dest) => Some(TaskOp::ImportManyTo { paths, dest }),
                Job::ImportVirtual(v) => Some(TaskOp::ImportVirtual(v)),
                Job::Mkdir(name) => Some(TaskOp::Mkdir(name)),
                Job::DeleteMany(names) => Some(TaskOp::DeleteMany(names)),
                Job::Verify => Some(TaskOp::Verify),
                Job::Change(op) => Some(op),
            };
            if let (Some(op), Some(shared)) = (op, shared) {
                run_task(op, &shared);
                unsafe {
                    PostMessageW(main_hwnd(), WM_TASK_DONE, 0, 0);
                }
            }
            unsafe {
                PostMessageW(main_hwnd(), WM_JOB_DONE, 0, 0);
            }
        }
    });
}

/// Puts a name conflict to the user: the worker waits while the window
/// thread shows the dialog.
struct GuiResolver;

impl rawfscore::app::conflict::ConflictResolver for GuiResolver {
    fn resolve(
        &mut self,
        conflict: &rawfscore::app::conflict::Conflict,
    ) -> rawfscore::app::conflict::Reply {
        use rawfscore::app::conflict::{ConflictAnswer, Reply};
        let (tx, rx) = std::sync::mpsc::channel::<Reply>();
        let request = Box::into_raw(Box::new((conflict.clone(), tx)));
        // SAFETY: on success the window procedure takes the box back; on
        // failure nobody else has it, so it is freed here.
        let posted = unsafe { PostMessageW(main_hwnd(), WM_ASK_CONFLICT, 0, request as LPARAM) };
        if posted == 0 {
            // SAFETY: the message was not posted, the pointer is still ours.
            drop(unsafe { Box::from_raw(request) });
            return Reply::once(ConflictAnswer::Cancel);
        }
        rx.recv().unwrap_or(Reply::once(ConflictAnswer::Cancel))
    }
}

/// Asks for the keys of the locked parts of the open volume until all are
/// unlocked or the user opens it as it is. Runs on the window thread.
fn ask_keys() {
    let mut error: Option<String> = None;
    loop {
        let parts = with_app(|app| app.locked_parts());
        if parts.is_empty() {
            break;
        }
        match crate::keybox::ask(&parts, error.as_deref()) {
            crate::keybox::KeyReply::OpenLocked => break,
            crate::keybox::KeyReply::Unlock { part, mut secret } => {
                let done = with_app(|app| app.unlock_part(&part, &secret));
                // The typed secret does not stay in memory longer than this.
                rawfscore::app::wipe_string(std::mem::take(&mut secret));
                error = match done {
                    Ok(()) => None,
                    Err(rawfscore::fs_core::FsError::WriteRefused(_)) => Some(tr("key.wrong")),
                    Err(e) => Some(e.to_string()),
                };
            }
        }
    }
    refresh_views();
}

/// The engine runs outside the state lock, so the window stays alive.
fn run_task(op: TaskOp, shared: &rawfscore::app::Progress) {
    let Some(mut task) = with_app(|app| app.begin_task(op)) else {
        return;
    };
    task.set_resolver(Box::new(GuiResolver));
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| task.run(shared)));
    with_app(|app| app.end_task(task, ran.is_err()));
}

/// Refreshes the status bar (text and the right-side shapes).
pub fn status_refresh() {
    let hwnd = status_hwnd();
    if hwnd.is_null() {
        return;
    }
    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
}

// Child handles, set at creation.
static H_TOP: AtomicUsize = AtomicUsize::new(0);
static H_START: AtomicUsize = AtomicUsize::new(0);
static H_FILES: AtomicUsize = AtomicUsize::new(0);
static H_PREVIEW: AtomicUsize = AtomicUsize::new(0);
static H_LOG: AtomicUsize = AtomicUsize::new(0);
static H_STATUS: AtomicUsize = AtomicUsize::new(0);
static H_PAGES: AtomicUsize = AtomicUsize::new(0);

pub fn status_hwnd() -> HWND {
    H_STATUS.load(Relaxed) as HWND
}

fn store(cell: &AtomicUsize, h: HWND) {
    cell.store(h as usize, Relaxed);
}

fn hwnd_of(cell: &AtomicUsize) -> HWND {
    cell.load(Relaxed) as HWND
}

/// The window of the file list.
pub fn files_hwnd() -> HWND {
    hwnd_of(&H_FILES)
}

/// Every window of the program that takes a drop: the main window and its
/// panes.
fn drop_windows() -> Vec<HWND> {
    let cells = [
        &H_TOP, &H_START, &H_FILES, &H_PREVIEW, &H_LOG, &H_STATUS, &H_PAGES,
    ];
    let mut all = vec![main_hwnd()];
    all.extend(cells.iter().map(|c| hwnd_of(c)));
    all.retain(|h| !h.is_null());
    all
}

/// The current page index into PAGES.
static CUR_PAGE: AtomicUsize = AtomicUsize::new(HOME_PAGE);

pub fn cur_page() -> usize {
    CUR_PAGE.load(Relaxed)
}

/// Selects a page and lays the window out again.
pub fn select_page(pi: usize) {
    CUR_PAGE.store(pi.min(PAGES.len() - 1), Relaxed);
    refresh_views();
}

/// Lays out and repaints everything (call without the state lock).
pub fn refresh_views() {
    layout();
    // The gaps between the panes belong to the main window: erase them too,
    // or they keep the colors of an earlier theme.
    unsafe { InvalidateRect(main_hwnd(), std::ptr::null(), 1) };
    for cell in [
        &H_TOP, &H_START, &H_FILES, &H_PREVIEW, &H_LOG, &H_STATUS, &H_PAGES,
    ] {
        unsafe { InvalidateRect(hwnd_of(cell), std::ptr::null(), 0) };
    }
    crate::dirstat::sync();
}

/// Changes folder.
pub fn navigate(f: impl FnOnce(&mut App)) {
    with_app(f);
    refresh_views();
}

/// Short text of one selector entry.
pub fn volume_label(app: &App, v: &rawfscore::app::Volume) -> String {
    let mut t = match v.disk.strip_prefix("PhysicalDrive") {
        Some(n) => format!("{} {n}", app.lang.tr("ui.disk_n")),
        None => v.disk.clone(),
    };
    if !v.model.is_empty() {
        t.push_str(&format!(" · {}", v.model));
    } else if v.removable {
        t.push_str(&format!(" · {}", app.lang.tr("ui.removable_disk")));
    }
    if v.partition > 0 {
        t.push_str(&format!(" · #{}", v.partition));
    }
    if !v.name.is_empty() {
        t.push_str(&format!(" · {}", v.name));
    }
    if let Some(fs) =
        v.fs.as_ref()
            .or((v.windows && !v.win_fs.is_empty()).then_some(&v.win_fs))
    {
        t.push_str(&format!(" · {fs}"));
    }
    if let Some(n) = v.size {
        t.push_str(&format!(" · {}", rawfscore::fs_core::human_bytes(n)));
    }
    t
}

/// Why an entry without a Linux filesystem cannot be opened.
pub fn volume_note(app: &App, v: &rawfscore::app::Volume) -> String {
    app.lang.tr(if v.windows {
        "ui.windows_volume"
    } else if v.readable {
        "ui.no_linux"
    } else {
        "ui.unreadable"
    })
}

/// What the selector shows: the open volume, or the invitation.
pub fn volume_title(app: &App) -> String {
    let (Some(o), Some(t)) = (app.opened.as_ref(), app.target.as_ref()) else {
        return app.lang.tr("ui.pick");
    };
    let known = app
        .volumes
        .iter()
        .find(|v| v.path == o.path && v.partition == o.partition);
    match known {
        Some(v) => volume_label(app, v),
        None => {
            let name = o.path.rsplit(['\\', '/']).next().unwrap_or(&o.path);
            if o.partition > 0 {
                format!("{name} · #{} · {}", o.partition, t.kind())
            } else {
                format!("{name} · {}", t.kind())
            }
        }
    }
}

/// Opens another volume. It always starts read-only.
pub fn select_volume(path: String, partition: usize) {
    if crate::dragout::copying() {
        crate::dragout::explain_busy();
        return;
    }
    if is_working() {
        return;
    }
    with_app(|app| {
        app.close_target();
        app.parts.clear();
        app.write_mode = false;
        app.source_path = path.clone();
        app.partition = partition;
    });
    CUR_PAGE.store(HOME_PAGE, Relaxed);
    send_job(Job::Open);
    refresh_views();
}

/// The drop list of the selector, at a screen point.
pub fn pick_volume(x: i32, y: i32, min_w: i32) {
    let (items, choices) = with_app(|app| {
        let mut items = Vec::new();
        let mut choices = Vec::new();
        for v in &app.volumes {
            let current = app
                .opened
                .as_ref()
                .is_some_and(|o| o.path == v.path && o.partition == v.partition);
            let mut label = volume_label(app, v);
            if v.fs.is_none() {
                label = format!("{label} · {}", volume_note(app, v));
            }
            items.push(
                Item::new(&label)
                    .checked(current)
                    .enabled(v.fs.is_some())
                    .tip(&v.path),
            );
            choices.push((v.path.clone(), v.partition));
        }
        // The partitions of an image with several of them.
        if !app.volumes.iter().any(|v| v.path == app.source_path) {
            let linux: Vec<_> = app
                .parts
                .iter()
                .filter(|p| {
                    p.fs_guess
                        .as_deref()
                        .is_some_and(rawfscore::app::is_linux_fs)
                })
                .collect();
            if linux.len() > 1 {
                for p in linux {
                    let label = format!(
                        "#{} · {} · {}",
                        p.index,
                        p.fs_guess.clone().unwrap_or_default(),
                        rawfscore::fs_core::human_bytes(p.size_bytes)
                    );
                    let current = app.opened.as_ref().is_some_and(|o| o.partition == p.index);
                    items.push(Item::new(&label).checked(current));
                    choices.push((app.source_path.clone(), p.index));
                }
            }
        }
        if items.is_empty() {
            items.push(Item::new(&app.lang.tr("ui.no_disks")).enabled(false));
        }
        items.push(Item::sep());
        items.push(Item::new(&app.lang.tr("ui.refresh_disks")));
        (items, choices)
    });
    let refresh = items.len() - 1;
    match menu::pick(items, x, y, min_w) {
        Some(i) if i == refresh => do_command(CMD_REFRESH_DISKS),
        Some(i) => {
            if let Some((path, part)) = choices.get(i).cloned() {
                select_volume(path, part);
            }
        }
        None => {}
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Extraction: its own thread and file handle
// ---------------------------------------------------------------------------------------------------------------

/// Says in the status bar that something is still running.
pub fn explain_wait() {
    with_app(|app| app.status = app.lang.tr("ui.busy_wait"));
    status_refresh();
}

/// True while a long operation uses the volume.
pub fn is_working() -> bool {
    progress::active() || crate::dragout::copying()
}

/// Free bytes of the disk that holds `path`.
fn disk_free(path: &std::path::Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut free = 0u64;
    // SAFETY: NUL-terminated path; the out pointer is valid, the others are null.
    let ok = unsafe {
        GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, null_mut(), null_mut())
    };
    (ok != 0).then_some(free)
}

/// Edit the selected file: extract it to a private temp folder, open it with
/// the program the user has for it, and put every save back into the volume.
fn start_edit() {
    if is_busy() || is_working() {
        explain_wait();
        return;
    }
    match with_app(|app| app.edit_start()) {
        rawfscore::app::EditStart::No => {}
        rawfscore::app::EditStart::Reopen(local) => open_for_edit(&local.to_string_lossy()),
        rawfscore::app::EditStart::Extract {
            plan,
            volume,
            folder,
            name,
            dir,
            size,
        } => {
            if size >= rawfscore::editing::BIG_EDIT_SIZE {
                let text = with_app(|app| app.say("ui.edit_confirm_big", &[&size.div_ceil(1 << 20)]));
                if !crate::msgbox::confirm(&text) {
                    let _ = std::fs::remove_dir_all(&dir);
                    return;
                }
            }
            spawn_extracts_for_edit(plan, volume, folder, name, dir)
        }
    }
}

/// Opens a working copy with the editor of its type (the "edit" verb, else
/// "open").
fn open_for_edit(path: &str) {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let file = w(path);
    let mut shown = false;
    for verb in ["edit", "open"] {
        let v = w(verb);
        // SAFETY: NUL-terminated strings that live through the call.
        let r = unsafe {
            ShellExecuteW(
                main_hwnd(),
                v.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1, /* SW_SHOWNORMAL */
            )
        };
        if r as usize > 32 {
            shown = true;
            break;
        }
    }
    with_app(|app| {
        app.status = if shown {
            app.lang.tr("ui.edit_started")
        } else {
            app.lang.tr("ui.edit_open_fail")
        };
    });
    status_refresh();
}

/// Extracts the file for editing on its own thread (with the extraction
/// window) and, when it is there, registers the session and asks the window
/// to open it.
fn spawn_extracts_for_edit(
    plan: rawfscore::app::ExtractPlan,
    volume: String,
    folder: String,
    name: String,
    dir: std::path::PathBuf,
) {
    let dest = plan.dest.clone();
    spawn_extracts_then(vec![plan], move |good| {
        if !good {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let local = std::path::PathBuf::from(&dest);
        let added = with_app(|app| app.edit_register(&volume, &folder, &name, &dir, &local));
        if added {
            EDIT_OPEN.lock().unwrap_or_else(|e| e.into_inner()).push(dest);
            unsafe {
                PostMessageW(main_hwnd(), WM_EDIT_OPEN, 0, 0);
            }
        }
    });
}

/// Makes a disk image on its own thread, with the progress window (bytes,
/// speed, time left, unreadable sectors, Cancel). The summary is logged, shown
/// in the status bar and in a message box when the copy is over.
fn start_image(req: crate::imgdlg::Request) {
    use crate::draw::Shape;
    if is_busy() || is_working() {
        explain_wait();
        return;
    }
    // The folder of the image must have room for it (a sparse image can need
    // less: the person decides).
    let need = if req.len > 0 {
        req.len
    } else {
        rawfscore::imaging::range_len(&req.path, req.base).unwrap_or(0)
    };
    let folder = std::path::Path::new(&req.dest)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| std::path::PathBuf::from("."), std::path::Path::to_path_buf);
    if let Some(free) = disk_free(&folder)
        && need > free
        && !crate::msgbox::confirm(&with_app(|app| {
            app.say(
                "img_lock.confirm_space",
                &[&rawfscore::fs_core::human_bytes(need), &rawfscore::fs_core::human_bytes(free)],
            )
        }))
    {
        return;
    }
    with_app(|app| {
        let line = app.lang.tr("img_lock.log_start");
        app.push_log(LogKind::Info, line);
    });
    let shared = progress::begin(progress::Kind::Image);
    std::thread::spawn(move || {
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rawfscore::imaging::create_image(&req.path, req.base, req.len, &req.dest, &req.opts, &shared)
        }));
        let result = ran.unwrap_or_else(|_| {
            Err(rawfscore::imaging::ImageError::Dest(
                "internal".into(),
                std::io::Error::other(tr("ui.err_internal")),
            ))
        });
        let summary = with_app(|app| {
            let (cancelled, bad, verified) = match &result {
                Ok(r) => (r.cancelled, r.bad_sectors, r.verified),
                Err(_) => (false, 0, None),
            };
            let made = app.finish_image(&req.dest, result);
            let shape = match (made, cancelled, bad) {
                (true, _, 0) => Shape::Ok,
                (true, _, _) => Shape::Warn,
                (false, true, _) => Shape::Info,
                (false, false, _) => Shape::Err,
            };
            let mut text = app.status.clone();
            if verified == Some(true) {
                text.push_str("\n");
                text.push_str(&app.lang.tr("img_lock.log_verified"));
            }
            (shape, text)
        });
        *IMAGE_RESULT.lock().unwrap_or_else(|e| e.into_inner()) = Some(summary);
        unsafe {
            PostMessageW(main_hwnd(), WM_IMAGE_DONE, 0, 0);
        }
    });
    refresh_views();
}

fn start_extract() {
    if is_busy() || is_working() || with_app(|app| app.selected.is_none()) {
        return;
    }
    let title = tr("ui.pick_folder");
    let Some(folder) = shell::pick_folder(&title) else {
        return;
    };
    // Several marked rows: all of them, as a drag of them would.
    if several_marked() {
        let names: Vec<String> = acted_entries().into_iter().map(|(n, _)| n).collect();
        copy_into(&names, &folder);
        return;
    }
    let Some(plan) = with_app(|app| app.extract_plan(&folder)) else {
        return;
    };
    spawn_extracts(vec![plan]);
}

/// Copies the named entries of the folder on screen into a host folder, on
/// the program's own progress window: a drag let go over Explorer.
pub fn copy_into(names: &[String], folder: &str) {
    if is_busy() || is_working() {
        explain_wait();
        return;
    }
    let plans = with_app(|app| app.drag_plans(names, folder));
    if plans.is_empty() {
        return;
    }
    spawn_extracts(plans);
}

/// Runs the plans on their own thread with the extraction window.
fn spawn_extracts(plans: Vec<rawfscore::app::ExtractPlan>) {
    spawn_extracts_then(plans, |_| {});
}

/// The same, and `then(true)` runs on that thread once every plan went
/// through (`false`: one failed, was cancelled or the extraction panicked).
fn spawn_extracts_then(
    plans: Vec<rawfscore::app::ExtractPlan>,
    then: impl FnOnce(bool) + Send + 'static,
) {
    let shared = progress::begin(progress::Kind::Extract);
    std::thread::spawn(move || {
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rawfscore::app::run_extracts(&plans, &shared)
        }));
        let good = match ran {
            Ok(results) => {
                let mut good = results.len() == plans.len();
                for (plan, result) in plans.iter().zip(results) {
                    good &= matches!(&result, Ok(r) if !r.cancelled);
                    with_app(|app| app.finish_extract(plan, result));
                }
                good
            }
            Err(_) => {
                if let Some(plan) = plans.first() {
                    let err = rawfscore::fs_core::FsError::Unsupported(tr("ui.err_internal"));
                    with_app(|app| app.finish_extract(plan, Err(err)));
                }
                false
            }
        };
        then(good);
        unsafe {
            PostMessageW(main_hwnd(), WM_EXTRACT_DONE, 0, 0);
        }
    });
    refresh_views();
}

// ---------------------------------------------------------------------------------------------------------------
// Files dropped on the window
// ---------------------------------------------------------------------------------------------------------------

fn is_image(path: &str) -> bool {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    ["img", "dd", "raw", "iso", "vhd", "bin", "001"].contains(&ext.as_str())
}

/// With a writable volume the files are imported (after a confirmation);
/// otherwise a dropped image is opened.
fn handle_drop(files: Vec<String>, folder: Option<String>) {
    // Our own entries dragged and let go over the window are not an import.
    if crate::dragout::copying() {
        crate::dragout::explain_busy();
        return;
    }
    if is_busy() || is_working() {
        explain_wait();
        return;
    }
    let Some(first) = files.first().cloned() else {
        return;
    };
    match drop_mode(Some(&files)) {
        DropMode::Import => {
            let (head, to, cwd) = with_app(|app| {
                (
                    app.lang.tr("ui.confirm_import"),
                    app.lang.tr("ui.import_to"),
                    app.current_path(),
                )
            });
            let mut names: Vec<String> = files
                .iter()
                .take(8)
                .map(|p| {
                    std::path::Path::new(p)
                        .file_name()
                        .map_or_else(|| p.clone(), |n| n.to_string_lossy().into_owned())
                })
                .collect();
            if files.len() > 8 {
                names.push("…".into());
            }
            let shown = folder.clone().unwrap_or(cwd);
            if crate::msgbox::confirm(&format!("{head}\n\n{}\n\n{to} {shown}", names.join("\n"))) {
                match folder {
                    Some(dest) => send_job(Job::ImportTo(files, dest)),
                    None => send_job(Job::ImportMany(files)),
                }
            }
        }
        DropMode::OpenImage => select_volume(first, 0),
        DropMode::Refused => {
            with_app(|app| app.status = app.lang.tr("ui.drop_need_write"));
            status_refresh();
        }
    }
}

/// What a drop does now.
pub enum DropMode {
    /// The files go into the open volume.
    Import,
    /// The (first) file is a disk image and is opened.
    OpenImage,
    /// Nothing: no volume in write mode.
    Refused,
}

/// What a drop of host files (`Some`, their paths) or of virtual files
/// (`None`) does with the program in its present state.
pub fn drop_mode(files: Option<&[String]>) -> DropMode {
    let (open, writing) = with_app(|app| (app.target.is_some(), app.can_write()));
    if open && writing && cur_page() == HOME_PAGE {
        return DropMode::Import;
    }
    match files {
        Some(f) if !open || f.first().is_some_and(|p| is_image(p)) => DropMode::OpenImage,
        _ => DropMode::Refused,
    }
}

/// Virtual files dropped on the window: the same question as for host files,
/// then the import reads them from the stream of their source.
fn handle_virtual_drop(import: rawfscore::app::VirtualImport) {
    if crate::dragout::copying() {
        crate::dragout::explain_busy();
        return;
    }
    if is_busy() || is_working() {
        explain_wait();
        return;
    }
    if !matches!(drop_mode(None), DropMode::Import) {
        with_app(|app| app.status = app.lang.tr("ui.drop_need_write"));
        status_refresh();
        return;
    }
    let (head, to) = with_app(|app| (app.lang.tr("ui.confirm_import"), app.lang.tr("ui.import_to")));
    let mut names = crate::dropin::top_names(&import.entries);
    if names.len() > 8 {
        names.truncate(8);
        names.push("…".into());
    }
    let shown = import.dest.clone();
    if crate::msgbox::confirm(&format!("{head}\n\n{}\n\n{to} {shown}", names.join("\n"))) {
        send_job(Job::ImportVirtual(Box::new(import)));
    }
}

/// Says why the Write switch went back to off: silence looks like a defect.
fn explain_refused_write() {
    let text = with_app(|app| {
        let why = app.write_refused.take()?;
        // Every reason, one per line (the volume can have several).
        let reasons: Vec<String> = if app.write_reasons.is_empty() {
            vec![why]
        } else {
            app.write_reasons.clone()
        };
        let lines: Vec<String> = reasons
            .iter()
            .map(|r| format!("\u{2022} {}", app.lang.shown(r)))
            .collect();
        Some(format!("{}\n\n{}", app.lang.tr("ui.refused"), lines.join("\n")))
    });
    if let Some(text) = text {
        crate::msgbox::info(crate::draw::Shape::Warn, &text);
    }
}

/// The whole layout: header, body, status bar.
fn layout() {
    let main = main_hwnd();
    if main.is_null() {
        return;
    }
    let mut rc = RECT::default();
    unsafe { GetClientRect(main, &mut rc) };
    let (cw, ch) = (rc.right, rc.bottom);
    // Read the state before any MoveWindow: it sends WM_SIZE synchronously
    // and the child handlers lock the state again.
    let (opened, show_log, show_preview) =
        with_app(|app| (app.target.is_some(), app.show_log, app.show_preview));
    let top_h = topbar::height();
    let status_h = theme::s(28);
    let gap = theme::s(8);
    let body_h = (ch - top_h - status_h - gap).max(0);
    let body_w = (cw - 2 * gap).max(0);
    let page = cur_page();
    let on = |cell: &AtomicUsize, visible: bool, x: i32, y: i32, wd: i32, ht: i32| unsafe {
        let h = hwnd_of(cell);
        if visible {
            MoveWindow(h, x, y, wd.max(0), ht.max(0), 1);
        }
        ShowWindow(
            h,
            if visible {
                8 /* SW_SHOWNA */
            } else {
                0
            },
        );
    };
    on(&H_TOP, true, 0, 0, cw, top_h);
    on(&H_STATUS, true, 0, (ch - status_h).max(0), cw, status_h);
    let explorer = page == HOME_PAGE;
    let files = explorer && opened;
    let log = files && show_log;
    let preview = files && show_preview;
    let log_h = if log {
        (body_h * 24 / 100).max(theme::s(110))
    } else {
        0
    };
    let upper_h = body_h - log_h - if log { gap } else { 0 };
    let prev_w = if preview {
        (body_w * 36 / 100).max(theme::s(220))
    } else {
        0
    };
    let files_w = body_w - prev_w - if preview { gap } else { 0 };
    on(&H_START, explorer && !opened, gap, top_h, body_w, body_h);
    on(&H_PAGES, !explorer, gap, top_h, body_w, body_h);
    on(&H_FILES, files, gap, top_h, files_w, upper_h);
    on(
        &H_PREVIEW,
        preview,
        gap + files_w + gap,
        top_h,
        prev_w,
        upper_h,
    );
    on(&H_LOG, log, gap, top_h + upper_h + gap, body_w, log_h);
}

// ---------------------------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------------------------

/// Runs one command of the program (button, menu pick, accelerator).
pub fn do_command(cmd: u16) {
    // While an operation uses the volume, nothing may change it.
    let changes = [
        CMD_OPEN_IMAGE,
        CMD_OPEN_PATH,
        CMD_REOPEN,
        CMD_IMPORT,
        CMD_NEWFOLDER,
        CMD_DELETE,
        CMD_RENAME,
        CMD_PROPERTIES,
        CMD_EDIT,
        CMD_CLOSE_VOLUME,
        CMD_ELEVATE,
        CMD_TOGGLE_WRITE,
        CMD_TOGGLE_DIRTY,
        CMD_EXTRACT,
        CMD_VERIFY,
        CMD_CREATE_IMAGE,
    ];
    if is_working() && changes.contains(&cmd) {
        if crate::dragout::copying() {
            crate::dragout::explain_busy();
        }
        return;
    }
    match cmd {
        CMD_OPEN_IMAGE => {
            if let Some(path) = dialogs::open_image_dialog() {
                select_volume(path, 0);
            }
        }
        CMD_OPEN_PATH => dialogs::ask_path(),
        CMD_CREATE_IMAGE => {
            if let Some(req) = crate::imgdlg::ask() {
                start_image(req);
            }
        }
        CMD_REFRESH_DISKS => send_job(Job::EnumDisks),
        CMD_REOPEN => reopen_or_refresh(),
        CMD_VERIFY => verify_selection(),
        CMD_EXTRACT => start_extract(),
        CMD_IMPORT => {
            if with_app(|app| app.can_write()) {
                dialogs::ask_import();
            }
        }
        CMD_NEWFOLDER => {
            if with_app(|app| app.can_write()) {
                dialogs::ask_new_folder();
            }
        }
        // One name for one entry: not with several rows marked.
        CMD_RENAME if several_marked() => {}
        CMD_RENAME => {
            let name = with_app(|app| app.can_write().then(|| app.selected_name()).flatten());
            if let Some(name) = name {
                dialogs::ask_rename(&name);
            }
        }
        CMD_DELETE => {
            if with_app(|app| app.can_write() && app.selected.is_some()) {
                let entries = acted_entries();
                if !entries.is_empty() {
                    dialogs::confirm_delete(entries);
                }
            }
        }
        CMD_EXIT => unsafe {
            PostMessageW(main_hwnd(), WM_CLOSE, 0, 0);
        },
        CMD_OPEN_LOGS => open_log_folder(),
        CMD_PROPERTIES => show_properties(),
        CMD_EDIT => start_edit(),
        CMD_HELP => select_page(HELP_PAGE),
        CMD_BACK => select_page(HOME_PAGE),
        CMD_CLOSE_VOLUME => close_volume(),
        CMD_ELEVATE => elevate(),
        CMD_VOLUME_INFO => crate::volinfo::show(),
        CMD_RECOVER => crate::undelwin::start(),
        CMD_TOGGLE_LOG => {
            with_app(|app| {
                app.show_log = !app.show_log;
                app.settings.show_log = app.show_log;
                let _ = app.settings.save();
            });
            refresh_views();
        }
        CMD_TOGGLE_PREVIEW => {
            with_app(|app| {
                app.show_preview = !app.show_preview;
                app.settings.show_preview = app.show_preview;
                let _ = app.settings.save();
            });
            refresh_views();
        }
        CMD_TOGGLE_WRITE => toggle_write(),
        CMD_TOGGLE_DIRTY => toggle_dirty(),
        CMD_THEME_SYSTEM => set_theme_mode(0),
        CMD_THEME_LIGHT => set_theme_mode(1),
        CMD_THEME_DARK => set_theme_mode(2),
        _ => {}
    }
    status_refresh();
}

/// With a volume open it reloads; on the start page it reads the disks again.
fn reopen_or_refresh() {
        // With a volume open it reloads; on the start page it reads the disks again.
        if with_app(|app| app.target.is_some() && !app.source_path.is_empty()) {
            send_job(Job::Open);
        } else {
            send_job(Job::EnumDisks);
        }
}

/// Verifies every marked file, or the open one.
fn verify_selection() {
        // Several marked rows: every file among them.
        if several_marked() {
            let names = acted_entries().into_iter().map(|(n, _)| n).collect();
            send_job(Job::Change(TaskOp::VerifyMany(names)));
        } else {
            send_job(Job::Verify);
        }
}

/// Closes the volume and goes back to the start page.
fn close_volume() {
        with_app(|app| {
            app.close_target();
            app.parts.clear();
            app.write_mode = false;
        });
        refresh_views();
        // Back on the start page: the disks may have changed.
        send_job(Job::EnumDisks);
}

/// Restarts the program with administrator rights.
fn elevate() {
        let _ = with_app(|app| app.settings.save());
        match rawfscore::elevate::restart_elevated() {
            Ok(true) => std::process::exit(0),
            Ok(false) => with_app(|app| {
                app.push_log(LogKind::Err, app.lang.tr("elevate.windows_only"));
            }),
            Err(e) => with_app(|app| {
                app.push_log(LogKind::Err, app.say("ui.log_elevate_fail", &[&e]));
            }),
        }
}

/// Turns the write mode on or off, asking before it goes on.
fn toggle_write() {
        let (writing, open, question) = with_app(|app| {
            let disk = app
                .opened
                .as_ref()
                .is_some_and(|o| rawfscore::disk::is_device_path(&o.path));
            (
                app.can_write(),
                app.target.is_some(),
                // With the notes of what else uses the disk or the image.
                app.write_question(if disk {
                    "ui.confirm_write_disk"
                } else {
                    "ui.confirm_write"
                }),
            )
        });
        if open && !is_busy() && (writing || crate::msgbox::confirm(&question)) {
            with_app(|app| {
                app.write_mode = !writing;
                let key = if writing {
                    "log.write_mode_off"
                } else {
                    "log.write_mode_on"
                };
                let line = app.lang.tr(key);
                app.push_log(LogKind::Info, line);
                let _ = app.settings.save();
            });
            send_job(Job::Open);
        }
}

/// Turns the opening of an unclean volume on or off.
fn toggle_dirty() {
        let reopen = with_app(|app| {
            app.allow_dirty = !app.allow_dirty;
            if app.allow_dirty {
                app.push_log(LogKind::Info, app.lang.tr("log.allow_dirty_on"));
            }
            let _ = app.settings.save();
            !app.source_path.is_empty()
        });
        if reopen {
            send_job(Job::Open);
        }
        refresh_views();
}

/// Changes to the language at `index` of the supported list.
fn set_language(index: usize) {
    if let Some(tag) = rawfscore::lang::SUPPORTED.get(index) {
        with_app(|app| app.set_language(tag));
        apply_theme();
        refresh_views();
    }
}

fn set_theme_mode(m: u8) {
    with_app(|app| {
        let choice = match m {
            1 => rawfscore::theme::ThemeChoice::Light,
            2 => rawfscore::theme::ThemeChoice::Dark,
            _ => rawfscore::theme::ThemeChoice::System,
        };
        app.set_theme(choice);
        app.settings.theme = choice.as_str().to_string();
        let _ = app.settings.save();
    });
    theme::set_mode(m);
    apply_theme();
    refresh_views();
}

/// Re-skins everything after a theme change.
pub fn apply_theme() {
    theme::dark_menus();
    let main = main_hwnd();
    if !main.is_null() {
        theme::skin(main);
        unsafe {
            InvalidateRect(main, std::ptr::null(), 1);
        }
    }
}

/// For a link: the selected entry (full path, empty when none) and the full
/// path where the link is suggested to be created (in the folder on screen).
fn link_paths(suffix: &str) -> (String, String) {
    with_app(|app| {
        let dir = app.current_path();
        match (app.selected_full_path(), app.selected_name()) {
            (Some(full), Some(name)) => (
                full,
                rawfscore::app::join_path(&dir, &format!("{name}-{suffix}")),
            ),
            _ => (String::new(), rawfscore::app::join_path(&dir, suffix)),
        }
    })
}

/// Opens the Explorer context menu of the file list at a screen point.
// What the items of the menus do besides a plain command.
const CTX_SUBVOLUME: u16 = 1;
const CTX_SYMLINK: u16 = 2;
const CTX_HARDLINK: u16 = 3;
const CTX_MOVE: u16 = 4;
const CTX_COMPARE: u16 = 5;
const CTX_LANGUAGE: u16 = 6;
const CTX_ABOUT: u16 = 7;
const CTX_DS_NEW: u16 = 8;
const CTX_DS_SNAP: u16 = 9;
const CTX_DS_CLONE: u16 = 10;
const CTX_DS_DESTROY: u16 = 11;
const CTX_REFLINK: u16 = 12;

pub fn show_file_context_menu(x: i32, y: i32) {
    // Read outside `with_app`: the marks take the state lock themselves.
    let marked = crate::filelist::marked_names();
    let several = marked.len() > 1;
    let any_file = several
        && with_app(|app| {
            app.entries
                .iter()
                .any(|e| marked.contains(&e.name) && !e.is_dir && !e.is_symlink)
        });
    let items = with_app(|app| {
        let can_write = app.can_write();
        let has_sel = app.selected.is_some();
        let t = |k: &str| app.lang.tr(k);
        let ds = app.dataset_target();
        let one = can_write && has_sel && app.selected_metadata().is_some();
        // What names or compares one entry is off with several marked.
        let single = !several;
        vec![
            Item::new(&t("menu.file.extract"))
                .enabled(has_sel)
                .tip(&t("dialog.extract_hint"))
                .cmd(CMD_EXTRACT),
            Item::sep(),
            Item::new(&t("menu.file.import")).enabled(can_write).cmd(CMD_IMPORT),
            Item::new(&t("menu.file.new_folder")).enabled(can_write).cmd(CMD_NEWFOLDER),
            Item::new(&t("menu.file.new_subvolume"))
                .enabled(can_write && app.is_btrfs())
                .cmd(CTX_SUBVOLUME),
            Item::new(&t("zfs_create.menu_new"))
                .enabled(ds.as_ref().is_some_and(|d| can_write && d.1.kind == DatasetKind::Filesystem))
                .cmd(CTX_DS_NEW),
            Item::new(&t("zfs_create.menu_snapshot"))
                .enabled(ds.as_ref().is_some_and(|d| can_write && d.1.kind == DatasetKind::Filesystem))
                .cmd(CTX_DS_SNAP),
            Item::new(&t("zfs_create.menu_clone"))
                .enabled(ds.as_ref().is_some_and(|d| can_write && d.1.kind == DatasetKind::Snapshot))
                .cmd(CTX_DS_CLONE),
            Item::new(&t("zfs_create.menu_destroy"))
                .enabled(ds.as_ref().is_some_and(|d| can_write && !d.1.is_pool_root))
                .danger(true)
                .cmd(CTX_DS_DESTROY),
            Item::new(&t("menu.file.symlink")).enabled(can_write && single).cmd(CTX_SYMLINK),
            Item::new(&t("menu.file.hardlink"))
                .enabled(can_write && has_sel && single)
                .cmd(CTX_HARDLINK),
            Item::new(&t("xfsw.reflink_menu"))
                .enabled(can_write && has_sel && single && app.can_reflink())
                .cmd(CTX_REFLINK),
            Item::sep(),
            Item::new(&format!("{}\tF2", t("menu.file.rename")))
                .enabled(can_write && has_sel && single)
                .cmd(CMD_RENAME),
            Item::new(&t("menu.file.move")).enabled(can_write && has_sel).cmd(CTX_MOVE),
            Item::new(&format!("{}\tAlt+Enter", t("menu.file.properties")))
                .enabled(one)
                .cmd(CMD_PROPERTIES),
            Item::sep(),
            Item::new(&format!("{}\tDel", t("menu.file.delete")))
                .enabled(can_write && has_sel)
                .danger(true)
                .cmd(CMD_DELETE),
            Item::sep(),
            Item::new(&t("menu.tools.verify"))
                .enabled(if several { any_file } else { app.can_verify() })
                .cmd(CMD_VERIFY),
            Item::new(&t("menu.tools.compare"))
                .enabled(app.can_verify() && single)
                .cmd(CTX_COMPARE),
            Item::sep(),
            Item::new(&t("menu.file.edit"))
                .enabled(can_write && app.can_verify() && single)
                .tip(&t("dialog.edit_hint"))
                .cmd(CMD_EDIT),
        ]
    });
    let tags: Vec<u16> = items.iter().map(|i| i.cmd).collect();
    let Some((picked, _)) = menu::pick_context_nested(items, x, y, theme::s(240)) else {
        return;
    };
    match tags[picked] {
        CMD_EXTRACT | CMD_IMPORT | CMD_NEWFOLDER | CMD_RENAME | CMD_PROPERTIES | CMD_DELETE
        | CMD_VERIFY | CMD_EDIT => do_command(tags[picked]),
        CTX_SUBVOLUME if !is_working() => dialogs::ask_new_subvolume(),
        CTX_DS_NEW | CTX_DS_SNAP | CTX_DS_CLONE | CTX_DS_DESTROY if !is_working() => {
            let Some((path, info)) = with_app(|app| app.dataset_target()) else {
                return;
            };
            match tags[picked] {
                CTX_DS_NEW => dialogs::ask_new_dataset(&path),
                CTX_DS_SNAP => dialogs::ask_snapshot(&path),
                CTX_DS_CLONE => dialogs::ask_clone(&path),
                _ => dialogs::confirm_destroy(&path, &info.name, info.kind == DatasetKind::Snapshot),
            }
        }
        CTX_SYMLINK if !is_working() && !several_marked() => {
            let (target, at) = link_paths("link");
            dialogs::ask_symlink(&target, &at)
        }
        CTX_HARDLINK if !is_working() && !several_marked() => {
            let (source, at) = link_paths("link");
            dialogs::ask_hard_link(&source, &at)
        }
        CTX_REFLINK if !is_working() && !several_marked() => {
            let (source, at) = link_paths("copy");
            dialogs::ask_reflink(&source, &at)
        }
        CTX_MOVE if !is_working() => {
            let folder = with_app(|app| app.current_path());
            dialogs::ask_move(&folder)
        }
        CTX_COMPARE if !is_working() && !several_marked() => {
            if let Some(path) = dialogs::any_file(&tr("menu.tools.compare")) {
                send_job(Job::Change(TaskOp::Compare(path)));
            }
        }
        _ => {}
    }
}

/// Whether more than one row of the list is marked.
pub fn several_marked() -> bool {
    crate::filelist::marked_names().len() > 1
}

/// The entries a command acts on, as (name, is a folder): every marked row
/// when several are marked, in the order of the list on screen, otherwise
/// the selected one.
pub fn acted_entries() -> Vec<(String, bool)> {
    let marked = crate::filelist::marked_names();
    with_app(|app| {
        if marked.len() > 1 {
            app.entries
                .iter()
                .filter(|e| marked.contains(&e.name))
                .map(|e| (e.name.clone(), e.is_dir))
                .collect()
        } else {
            app.selected
                .and_then(|i| app.entries.get(i))
                .map(|e| vec![(e.name.clone(), e.is_dir)])
                .unwrap_or_default()
        }
    })
}

/// The properties window of the selected entry (write mode only: the
/// window changes the entry).
fn show_properties() {
    // Several marked rows: all of them; otherwise the selected entry.
    let marked = crate::filelist::marked_names();
    let props = with_app(|app| {
        if !app.can_write() {
            return None;
        }
        let names: Vec<String> = if marked.len() > 1 {
            // In the order of the list on screen.
            app.entries
                .iter()
                .filter(|e| marked.contains(&e.name))
                .map(|e| e.name.clone())
                .collect()
        } else {
            vec![app.selected_name()?]
        };
        let folder = app.current_path();
        let mut items = Vec::new();
        let mut attributes = Vec::new();
        let mut caps = rawfscore::fs_engine::PropCaps::ALL;
        for name in &names {
            let m = app.metadata_of(name)?;
            caps = m.caps;
            if names.len() == 1 {
                attributes = m.attributes.clone();
            }
            items.push(permdialog::Item {
                name: name.clone(),
                path: rawfscore::app::join_path(&folder, name),
                is_dir: app.is_dir_named(name)?,
                mode: m.mode,
                uid: m.uid,
                gid: m.gid,
                immutable: m.immutable,
                append: m.append,
            });
        }
        let (users, groups) = app.id_names();
        Some(permdialog::Props {
            items,
            attributes,
            users,
            groups,
            caps,
        })
    });
    if let Some(p) = props {
        permdialog::ask(p);
    }
}

/// Opens the folder of the logs in Explorer (made when it does not exist).
fn open_log_folder() {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let dir = rawfscore::applog::log_dir();
    if rawfscore::applog::is_link(&dir) {
        return;
    }
    let _ = std::fs::create_dir_all(&dir);
    let (verb, path) = (w("open"), w(&dir.to_string_lossy()));
    // SAFETY: NUL-terminated strings that live through the call.
    unsafe {
        ShellExecuteW(
            main_hwnd(),
            verb.as_ptr(),
            path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1, /* SW_SHOWNORMAL */
        );
    }
}

/// The menu of the program (the "..." button).
pub fn show_app_menu(x: i32, y: i32) {
    let items = with_app(|app| {
        let t = |k: &str| app.lang.tr(k);
        let open = app.target.is_some();
        vec![
            // One refresh: the folder on screen with a volume open, the disks
            // on the start page.
            Item::new(&format!("{}\tF5", t("menu.view.refresh"))).cmd(CMD_REOPEN),
            Item::new(&format!("{}\tCtrl+L", t("ui.open_path"))).cmd(CMD_OPEN_PATH),
            Item::new(&t("img_lock.menu")).cmd(CMD_CREATE_IMAGE),
            Item::sep(),
            Item::new(&format!("{}\tCtrl+W", t("ui.close_volume")))
                .enabled(open)
                .cmd(CMD_CLOSE_VOLUME),
            Item::sep(),
            Item::new(&format!("{}\tCtrl+I", t("menu.view.info")))
                .enabled(open)
                .cmd(CMD_VOLUME_INFO),
            Item::new(&t("recover.menu")).enabled(app.can_undelete()).cmd(CMD_RECOVER),
            Item::new(&format!("{}\tF3", t("menu.view.preview")))
                .checked(app.show_preview)
                .cmd(CMD_TOGGLE_PREVIEW),
            Item::new(&format!("{}\tF4", t("menu.view.log")))
                .checked(app.show_log)
                .cmd(CMD_TOGGLE_LOG),
            Item::sep(),
            Item::new(&t("page.appearance")).sub(
                [
                    (
                        "menu.view.theme.system",
                        rawfscore::theme::ThemeChoice::System,
                        CMD_THEME_SYSTEM,
                    ),
                    (
                        "menu.view.theme.light",
                        rawfscore::theme::ThemeChoice::Light,
                        CMD_THEME_LIGHT,
                    ),
                    (
                        "menu.view.theme.dark",
                        rawfscore::theme::ThemeChoice::Dark,
                        CMD_THEME_DARK,
                    ),
                ]
                .map(|(key, choice, cmd)| {
                    Item::new(&t(key)).checked(app.theme == choice).cmd(cmd)
                })
                .into(),
            ),
            Item::new(&t("page.language")).cmd(CTX_LANGUAGE).sub(
                rawfscore::lang::SUPPORTED
                    .iter()
                    .zip(rawfscore::lang::DISPLAY_NAMES)
                    .map(|(tag, name)| {
                        Item::new(&format!("{name}\t{tag}")).checked(app.locale == *tag)
                    })
                    .collect(),
            ),
            Item::new(&format!("{}\tF1", t("page.help"))).cmd(CMD_HELP),
            Item::new(&t("page.about")).cmd(CTX_ABOUT),
            Item::new(&t("ui.open_logs")).cmd(CMD_OPEN_LOGS),
            Item::sep(),
            Item::new(&t("menu.file.exit")).cmd(CMD_EXIT),
        ]
    });
    let tags: Vec<(u16, Vec<u16>)> = items
        .iter()
        .map(|i| (i.cmd, i.sub.iter().map(|s| s.cmd).collect()))
        .collect();
    let Some((picked, sub)) = menu::pick_nested(items, x, y, theme::s(240)) else {
        return;
    };
    let (cmd, subs) = &tags[picked];
    match (*cmd, sub) {
        (CTX_LANGUAGE, Some(i)) => set_language(i),
        (_, Some(i)) => do_command(subs[i]),
        (CTX_ABOUT, None) => select_page(ABOUT_PAGE),
        (0 | CTX_LANGUAGE, None) => {}
        (cmd, None) => do_command(cmd),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Window
// ---------------------------------------------------------------------------------------------------------------

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_CREATE => {
                on_create(hwnd);
                0
            }
            WM_SIZE => {
                layout();
                0
            }
            WM_DPICHANGED => {
                on_dpi_changed(hwnd, lp);
                0
            }
            WM_ERASEBKGND => theme::erase(hwnd, wp),
            WM_COMMAND => {
                if lp == 0 {
                    do_command(lo(wp));
                }
                0
            }
            0x233 /* WM_DROPFILES */ => {
                handle_drop(shell::dropped_files(wp), None);
                0
            }
            WM_DROP_IN => {
                match crate::dropin::take(lp) {
                    Some(crate::dropin::Dropped::Files(files, folder)) => {
                        handle_drop(files, folder)
                    }
                    Some(crate::dropin::Dropped::Virtual(import)) => handle_virtual_drop(import),
                    None => {}
                }
                0
            }
            WM_TIMER if wp == progress::TIMER => {
                progress::tick();
                0
            }
            WM_TIMER if wp == EDIT_TIMER => {
                // A saved file goes back when no other operation runs.
                if !is_busy() && !is_working() {
                    if let Some(op) = with_app(|a| a.edit_poll()) {
                        send_job(Job::Change(op));
                    }
                }
                0
            }
            WM_EDIT_OPEN => {
                let paths: Vec<String> = std::mem::take(&mut *EDIT_OPEN.lock().unwrap_or_else(|e| e.into_inner()));
                for path in paths {
                    open_for_edit(&path);
                }
                0
            }
            WM_TIMER if wp == KEEP_TIMER => {
                with_app(|a| a.keep_alive());
                0
            }
            WM_TASK_DONE => {
                progress::end();
                0
            }
            WM_ASK_CONFLICT => {
                on_ask_conflict(lp);
                0
            }
            WM_ASK_KEYS => {
                progress::while_asking(ask_keys);
                0
            }
            WM_ASK_RT => {
                on_ask_rt();
                0
            }
            crate::undelwin::WM_UNDEL_READY => {
                progress::end();
                crate::undelwin::on_done(wp);
                refresh_views();
                0
            }
            WM_EXTRACT_DONE => {
                progress::end();
                refresh_views();
                0
            }
            WM_IMAGE_DONE => {
                progress::end();
                refresh_views();
                let result = IMAGE_RESULT.lock().unwrap_or_else(|e| e.into_inner()).take();
                if let Some((shape, text)) = result {
                    crate::msgbox::info(shape, &text);
                }
                0
            }
            WM_DRAG_STATE => {
                crate::dragout::sync_progress();
                refresh_views();
                0
            }
            WM_DIRSTAT => {
                InvalidateRect(hwnd_of(&H_FILES), std::ptr::null(), 0);
                status_refresh();
                0
            }
            WM_JOB_DONE => {
                BUSY.store(false, Relaxed);
                progress::end_if(progress::Kind::Open);
                refresh_views();
                explain_refused_write();
                0
            }
            WM_THEMECHANGED | WM_SETTINGCHANGE => {
                let contrast = theme::refresh_contrast();
                let dark_changed = theme::refresh_dark();
                if contrast || dark_changed {
                    apply_theme();
                }
                0
            }
            WM_GETMINMAXINFO => {
                let mm = &mut *(lp as *mut MINMAXINFO);
                mm.ptMinTrackSize.x = theme::s(640);
                mm.ptMinTrackSize.y = theme::s(460);
                0
            }
            WM_EXITSIZEMOVE => {
                // Saved as soon as it is moved or resized, not only on close.
                if !is_busy() {
                    save_window(hwnd);
                    with_app(|app| {
                        let _ = app.settings.save();
                    });
                }
                0
            }
            WM_CLOSE => {
                on_close(hwnd);
                0
            }
            WM_ENDSESSION => {
                if wp != 0 && !is_busy() {
                    save_window(hwnd);
                    with_app(|app| {
                        let _ = app.settings.save();
                    });
                }
                0
            }
            WM_DESTROY => {
                for h in drop_windows() {
                    crate::dropin::revoke(h);
                }
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }
}

/// Builds the child views and starts the first jobs.
fn on_create(hwnd: HWND) {
    unsafe {
        MAIN.store(hwnd as usize, Relaxed);
        theme::set_main(hwnd);
        store(&H_TOP, shell::create_child(topbar::CLASS, hwnd, ID_TOP));
        store(&H_START, shell::create_child(start::CLASS, hwnd, ID_START));
        store(&H_FILES, crate::filelist::create(hwnd, ID_FILES));
        store(&H_PREVIEW, previewcard::create(hwnd, ID_PREVIEW));
        store(&H_LOG, logcard::create(hwnd, ID_LOG));
        store(&H_PAGES, pagescard::create(hwnd, ID_PAGES));
        store(&H_STATUS, create_status(hwnd, ID_STATUS));
        shell::accept_drops(hwnd);
        for h in drop_windows() {
            crate::dropin::register(h);
        }
        SetTimer(hwnd, KEEP_TIMER, 5000, None);
        SetTimer(hwnd, EDIT_TIMER, 1000, None);
        rawfscore::editing::clean_old();
        let _ = rawfscore::editing::FREE_SPACE.set(disk_free);
        theme::skin(hwnd);
        layout();
        // First view: the disks and their volumes.
        send_job(Job::EnumDisks);
    }
}

/// Follows the rectangle Windows suggests for the new DPI.
fn on_dpi_changed(hwnd: HWND, lp: LPARAM) {
    unsafe {
        let r = &*(lp as *const RECT);
        theme::reset_fonts();
        SetWindowPos(
            hwnd,
            hwnd,
            r.left,
            r.top,
            r.right - r.left,
            r.bottom - r.top,
            0x4, /* SWP_NOZORDER */
        );
        refresh_views();
    }
}

/// Asks about a conflict that `GuiResolver` posted.
fn on_ask_conflict(lp: LPARAM) {
    unsafe {
        // `GuiResolver` posted a leaked box with this type.
        let request = Box::from_raw(
            lp as *mut (
                rawfscore::app::conflict::Conflict,
                std::sync::mpsc::Sender<rawfscore::app::conflict::Reply>,
            ),
        );
        let (conflict, reply) = *request;
        let answer = progress::while_asking(|| crate::conflictbox::ask(&conflict, &conflict.keep_name));
        let _ = reply.send(answer);
    }
}

/// Asks for the next device of an XFS realtime volume.
fn on_ask_rt() {
    unsafe {
        if let Some(key) = with_app(|app| app.needs_device())
            && let Some(path) = progress::while_asking(|| dialogs::any_file(&tr(key)))
        {
            with_app(|app| app.add_device(&path));
            refresh_views();
            // Still short of a device: ask for the next one.
            if with_app(|app| app.needs_device()).is_some() {
                // Plain message to the main window.
                PostMessageW(main_hwnd(), WM_ASK_RT, 0, 0);
            }
        }
    }
}

/// Closes the window unless something still running says otherwise.
fn on_close(hwnd: HWND) {
    unsafe {
        // A running operation is cancelled first; close again after.
        if progress::active() {
            progress::cancel();
            return;
        }
        // Closing now would break the copy the shell is making.
        if crate::dragout::copying() && !crate::msgbox::confirm(&tr("ui.drag_close")) {
            return;
        }
        if is_busy() {
            return;
        }
        // Saved files that did not go back yet would be left behind.
        if with_app(|app| app.edits_waiting()) > 0
            && !crate::msgbox::confirm(&tr("ui.edit_close"))
        {
            return;
        }
        save_window(hwnd);
        with_app(|app| {
            app.edits_end();
            let _ = app.settings.save();
        });
        DestroyWindow(hwnd);
    }
}

/// Remembers the window rectangle (96-dpi points) in the settings.
fn save_window(hwnd: HWND) {
    unsafe {
        let maxed = IsZoomed(hwnd) != 0;
        let mut r = RECT::default();
        if maxed || IsIconic(hwnd) != 0 {
            // The rectangle it returns to when restored.
            let mut place: WINDOWPLACEMENT = core::mem::zeroed();
            place.length = size_of::<WINDOWPLACEMENT>() as u32;
            if GetWindowPlacement(hwnd, &mut place) == 0 {
                return;
            }
            r = place.rcNormalPosition;
        } else if GetWindowRect(hwnd, &mut r) == 0 {
            return;
        }
        let dpi = theme::dpi().max(96);
        let to_points = |v: i32| (v * 96 / dpi).clamp(-32000, 32000);
        with_app(|app| {
            app.settings.window = Some(rawfscore::settings::WindowState {
                left: to_points(r.left),
                top: to_points(r.top),
                width: to_points(r.right - r.left).max(400),
                height: to_points(r.bottom - r.top).max(300),
                maximized: maxed,
            });
        });
    }
}

/// Where the main window opens: the saved rectangle, moved back inside the
/// work area of the nearest monitor when needed; on the first run, centered.
fn start_rect() -> (i32, i32, i32, i32, bool) {
    let saved = with_app(|app| app.settings.window);
    let dpi = theme::dpi();
    let px = |v: i32| v * dpi / 96;
    let rect = saved.map(|w| (px(w.left), px(w.top), px(w.width), px(w.height)));
    let pt = rect.map_or(POINT { x: 0, y: 0 }, |(x, y, wd, ht)| POINT {
        x: x + wd / 2,
        y: y + ht / 2,
    });
    unsafe {
        let mut mi: MONITORINFO = core::mem::zeroed();
        mi.cbSize = size_of::<MONITORINFO>() as u32;
        let mon = MonitorFromPoint(pt, 1 /* MONITOR_DEFAULTTONEAREST */);
        GetMonitorInfoW(mon, &mut mi);
        let work = (
            mi.rcWork.left,
            mi.rcWork.top,
            mi.rcWork.right,
            mi.rcWork.bottom,
        );
        let (x, y, wd, ht) = rawfscore::settings::fit_window(rect, work, (px(640), px(460)), 16);
        (x, y, wd, ht, saved.is_some_and(|w| w.maximized))
    }
}

/// The status bar: one plain child window painted by the main window proc.
fn create_status(parent: HWND, id: i32) -> HWND {
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = w("RawFSManagerStatus");
        shell::register_class("RawFSManagerStatus", Some(status_proc));
        CreateWindowExW(
            0,
            cls.as_ptr(),
            std::ptr::null(),
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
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

fn paint_status(hwnd: HWND) {
    shell::paint_buffered(hwnd, |dc, rc| {
    let pal = Pal::get();
    let f = theme::shared();
    theme::fill(dc, &rc, pal.card);
    theme::fill(
        dc,
        &RECT {
            left: 0,
            top: 0,
            right: rc.right,
            bottom: 1,
        },
        pal.rail_line,
    );
    let (pad, gap) = (theme::s(14), theme::s(10));
    let g = theme::Gfx::new(dc);
    let row = |x0: i32, x1: i32| RECT {
        left: x0,
        top: 1,
        right: x1,
        bottom: rc.bottom,
    };
    let cy = (rc.bottom + 1) / 2;
    with_app(|app| {
        use crate::draw::{Shape, badge};
        // From the right: who runs the program, the mode of the volume,
        // the busy clock; the status text gets the rest.
        let mut right = rc.right - pad;
        let (shape, t) = if crate::util::is_elevated() {
            (Shape::Ok, app.lang.tr("status.admin"))
        } else {
            (Shape::Warn, app.lang.tr("status.user"))
        };
        right -= badge(dc, &g, &pal, shape, &t, right, cy) + gap;
        if let Some(tgt) = app.target.as_ref() {
            let rw = app.write_mode && tgt.writable();
            let (shape, key) = if rw {
                (Shape::Warn, "badge.read_write")
            } else {
                (Shape::Locked, "badge.read_only")
            };
            let t = format!("{} · {}", tgt.kind(), app.lang.tr(key));
            right -= badge(dc, &g, &pal, shape, &t, right, cy) + gap;
        }
        if is_busy() {
            let t = app.lang.tr("status.busy");
            right -= badge(dc, &g, &pal, Shape::Busy, &t, right, cy) + gap;
        }
        if let Some((done, total)) = crate::dirstat::progress() {
            let t = app.say("ui.dir_counting", &[&done, &total]);
            let bw = theme::s(70);
            let tw = theme::measure(dc, &t, f.small, None).0;
            let bar = RECT {
                left: right - bw,
                top: cy - theme::s(2),
                right,
                bottom: cy + theme::s(2),
            };
            theme::fill(dc, &bar, pal.line);
            let mut part = bar;
            part.right = bar.left + (bw as usize * done / total.max(1)) as i32;
            theme::fill(dc, &part, pal.accent);
            right -= bw + theme::s(6);
            theme::text(dc, &t, &row(right - tw, right), f.small, pal.dim, 2);
            right -= tw + gap;
        }
        let hint = app.lang.tr("ui.hints");
        let (hw, _) = theme::measure(dc, &hint, f.small, None);
        if app.target.is_some() && right - hw - gap > theme::s(200) {
            theme::text(dc, &hint, &row(right - hw, right), f.small, pal.dim, 2);
            right -= hw + gap;
        }
        theme::text(
            dc,
            &app.lang.shown(&app.status),
            &row(pad, right.max(pad)),
            f.small,
            pal.dim,
            0,
        );
    });
            });
}

unsafe extern "system" fn status_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                paint_status(hwnd);
                0
            }
            WM_MOUSEMOVE => {
                let (x, y) = crate::util::xy(lp);
                theme::tips_hover(hwnd, x, y);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Entry
// ---------------------------------------------------------------------------------------------------------------

/// The application state, with what is useful to diagnose in the log.
fn new_app() -> App {
    let mut app = App::default();
    // What is useful to diagnose; never the source path or window place.
    rawfscore::applog::info(&format!(
        "administrator: {}; language {}; theme {}",
        crate::util::is_elevated(),
        app.locale,
        app.settings.theme,
    ));
    // What the program copies out belongs to the user, not to the group.
    match crate::util::own_new_files_as_user() {
        Ok(()) => rawfscore::applog::info("new files are owned by the signed-in user"),
        Err(code) => rawfscore::applog::warn(&format!(
            "could not make the signed-in user the owner of new files (Windows error {code})"
        )),
    }
    if rawfscore::applog::is_broken() {
        let line = app.lang.tr("ui.log_unusable");
        app.push_log(LogKind::Err, line);
    }
    app
}

/// Registers the window classes of the main window and its views, and
/// returns the instance and the main class name.
fn register_classes() -> (windows_sys::Win32::Foundation::HINSTANCE, Vec<u16>) {
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = w("RawFSManagerMain");
        let icon = LoadImageW(
            hinst,
            1 as windows_sys::core::PCWSTR,
            1, /* IMAGE_ICON */
            0,
            0,
            0x40, /* LR_DEFAULTSIZE */
        );
        let icon = if icon.is_null() {
            LoadIconW(null_mut(), IDI_APPLICATION)
        } else {
            icon as HICON
        };
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: icon,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: null_mut(), // WM_ERASEBKGND paints the page color
            lpszMenuName: std::ptr::null(),
            lpszClassName: cls.as_ptr(),
            hIconSm: icon,
        };
        RegisterClassExW(&wc);
        topbar::register();
        start::register();
        crate::filelist::register();
        previewcard::register();
        logcard::register();
        pagescard::register();
        theme::dark_menus();
        (hinst, cls)
    }
}

/// The keyboard shortcuts of the main window.
fn accelerators() -> HACCEL {
    unsafe {
        let keys = [
            // FVIRTKEY = 1, FCONTROL = 8.
            ACCEL {
                fVirt: 0x8 | 0x1,
                key: b'O' as u16,
                cmd: CMD_OPEN_IMAGE,
            },
            ACCEL {
                fVirt: 0x8 | 0x1,
                key: b'E' as u16,
                cmd: CMD_EXTRACT,
            },
            ACCEL {
                fVirt: 0x8 | 0x1,
                key: b'D' as u16,
                cmd: CMD_DELETE,
            },
            ACCEL {
                fVirt: 0x1,
                key: 0x72,
                cmd: CMD_TOGGLE_PREVIEW,
            },
            ACCEL {
                fVirt: 0x1,
                key: 0x73,
                cmd: CMD_TOGGLE_LOG,
            },
            ACCEL {
                fVirt: 0x1,
                key: 0x74,
                cmd: CMD_REOPEN,
            },
            ACCEL {
                fVirt: 0x1,
                key: 0x1B,
                cmd: CMD_BACK,
            },
            // Alt+Enter (FALT = 0x10): the properties of the entry.
            ACCEL {
                fVirt: 0x10 | 0x1,
                key: 0x0D,
                cmd: CMD_PROPERTIES,
            },
            ACCEL {
                fVirt: 0x8 | 0x1,
                key: b'L' as u16,
                cmd: CMD_OPEN_PATH,
            },
            ACCEL {
                fVirt: 0x8 | 0x1,
                key: b'W' as u16,
                cmd: CMD_CLOSE_VOLUME,
            },
            ACCEL {
                fVirt: 0x1,
                key: 0x70,
                cmd: CMD_HELP,
            },
            ACCEL {
                fVirt: 0x8 | 0x1,
                key: b'I' as u16,
                cmd: CMD_VOLUME_INFO,
            },
        ];
        let haccel = CreateAcceleratorTableW(keys.as_ptr(), keys.len() as i32);
        haccel
    }
}

pub fn run() {
    unsafe {
        let app = new_app();
        let _ = APP.set(Mutex::new(app));
        // Before any window or dialog uses COM.
        crate::dragout::allow_explorer();
        spawn_worker();
        // The theme before the window exists (fonts measure with it).
        let mode = with_app(|app| match app.theme {
            rawfscore::theme::ThemeChoice::Light => 1u8,
            rawfscore::theme::ThemeChoice::Dark => 2,
            rawfscore::theme::ThemeChoice::System => 0,
        });
        theme::set_mode(mode);
        menu::set_owner(null_mut());
        let (hinst, cls) = register_classes();
        let title = format!("{APP_NAME} {APP_VERSION}");
        let (x, y, wd, ht, maxed) = start_rect();
        let hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            w(&title).as_ptr(),
            0x02CF_0000, // WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN
            x,
            y,
            wd,
            ht,
            null_mut(),
            null_mut(),
            hinst,
            null_mut(),
        );
        if hwnd.is_null() {
            crate::msgbox::info(crate::draw::Shape::Err, &tr("ui.err_window"));
            return;
        }
        menu::set_owner(hwnd);
        with_app(|app| {
            app.status = app.lang.tr("status.ready");
        });
        ShowWindow(
            hwnd,
            if maxed {
                3 /* SW_SHOWMAXIMIZED */
            } else {
                5 /* SW_SHOW */
            },
        );
        UpdateWindow(hwnd);
        let haccel = accelerators();
        let mut m: MSG = core::mem::zeroed();
        loop {
            let got = GetMessageW(&mut m, null_mut(), 0, 0);
            if got == 0 {
                break;
            }
            if got == -1 {
                continue;
            }
            if TranslateAcceleratorW(hwnd, haccel, &m) != 0 {
                continue;
            }
            if IsDialogMessageW(hwnd, &m) != 0 {
                continue;
            }
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        // (the accelerator table lives until the process ends; Windows frees it)
        // The window is gone and the settings are saved: end the process
        // without waiting for thread-local destructors or GDI+ shutdown.
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};
        TerminateProcess(GetCurrentProcess(), 0);
    }
}
