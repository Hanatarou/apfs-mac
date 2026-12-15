//! Modal dialogs in the program's own form: a small card window over the
//! main window with the title, the fields (painted boxes around native
//! EDITs), and OK (primary) + Cancel (secondary). There are four: Extract
//! (destination folder), Import (local file + name), New folder (name) and
//! the delete confirmation (a red danger button, Cancel as the default; it
//! lists what will be deleted). Tab goes through the fields and the painted
//! buttons (Browse, Cancel, OK); Enter or Space presses the one in focus.
//! The host file dialog (a disk image to open, the file to import) uses the
//! common dialog, filtered to disk images.
use crate::appwin;
use crate::shell;
use crate::theme::{self, Pal};
use core::cell::{Cell, RefCell};
use core::ptr::null_mut;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::Dialogs::{GetOpenFileNameW, OPENFILENAMEW};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetFocus, GetKeyState, SetFocus,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::util::{w, POPUP_CAPTION};

const CLASS: &str = "RawFSManagerDialog";
const ID_EDIT1: i32 = 300;
const ID_EDIT2: i32 = 301;
const ID_BROWSE: i32 = 302;

struct Form {
    title_key: &'static str,
    /// Two fields instead of one.
    two_fields: bool,
    /// A hint paragraph instead of fields (the delete confirmation).
    text_only: bool,
    /// The OK button in the danger color ("Delete now").
    danger: bool,
    /// What the delete confirmation lists: name and whether it is a folder.
    names: Vec<(String, bool)>,
}

enum Answer {
    Cancelled,
    One(String),
    Two(String, String),
    Confirmed,
}

thread_local! {
    static STATE: RefCell<DialogState> = RefCell::new(DialogState::default());
    static FOCUS_EDIT: Cell<bool> = const { Cell::new(false) };
}

#[derive(Default)]
struct DialogState {
    result: Option<Answer>,
    done: bool,
    hwnd: isize,
    btn_ok: RECT,
    btn_cancel: RECT,
    btn_browse: RECT,
    hot: u8, // 1 = ok, 2 = cancel, 3 = browse
    /// The painted button that has the keyboard focus (same numbers as
    /// `hot`), or 0 when a field has it.
    vfocus: u8,
    /// The entries the delete confirmation lists.
    names: Vec<(String, bool)>,
    danger: bool,
    /// Title key: tells the dialogs apart when painting.
    title: &'static str,
}

/// (first field, second field, OK button) of a dialog.
fn labels(title: &str) -> (&'static str, &'static str, &'static str) {
    match title {
        "ui.open_path" => ("label.source", "", "ui.open"),
        "dialog.new_folder_title" => ("label.volume_name", "", "label.create"),
        "dialog.new_subvolume_title" => ("label.volume_name", "", "label.create"),
        "dialog.delete_title" => ("", "", "label.delete_now"),
        "zfs_create.new_title" => ("zfs_create.name", "zfs_create.props", "label.create"),
        "zfs_create.key_title" => ("zfs_create.key", "", "label.create"),
        "zfs_create.snapshot_title" => ("zfs_create.snap_name", "", "label.create"),
        "zfs_create.clone_title" => ("zfs_create.clone_parent", "zfs_create.name", "label.create"),
        "zfs_create.destroy_title" => ("", "", "zfs_create.destroy_now"),
        "dialog.rename_title" => ("dialog.rename_label", "", "dialog.apply"),
        "dialog.move_title" => ("dialog.move_label", "", "dialog.move_ok"),
        "dialog.hardlink_title" => ("dialog.link_source", "dialog.link_at", "label.create"),
        "xfsw.reflink_title" => ("dialog.link_source", "dialog.link_at", "label.create"),
        "dialog.symlink_title" => ("dialog.link_target", "dialog.link_at", "label.create"),
        _ => ("label.local_file", "label.volume_name", "label.import_now"),
    }
}

/// Only the import has a file to browse for.
const IMPORT: &str = "dialog.import_title";

/// What a Browse button chooses.
#[derive(Clone, Copy, PartialEq)]
enum Browse {
    /// Any file of this computer.
    AnyFile,
    /// A disk image of this computer.
    Image,
    /// A folder of the volume.
    Folder,
}

/// The field that has a Browse button beside it, and what it chooses.
fn browse_of(title: &str) -> Option<(usize, Browse)> {
    match title {
        IMPORT => Some((0, Browse::AnyFile)),
        "ui.open_path" => Some((0, Browse::Image)),
        "dialog.move_title" => Some((0, Browse::Folder)),
        "dialog.symlink_title" | "dialog.hardlink_title" | "xfsw.reflink_title" => {
            Some((1, Browse::Folder))
        }
        _ => None,
    }
}

/// The image dialog of "Open image": the common dialog with the disk image
/// filters. Returns the chosen path.
pub fn open_image_dialog() -> Option<String> {
    file_dialog(
        &appwin::tr("disk.open_image"),
        "img\0dd\0raw\0iso\0vhd\0vhdx\0bin\0001\0",
    )
}

fn file_dialog(title: &str, filters: &str) -> Option<String> {
    unsafe {
        let mut buf = [0u16; 1024];
        // The filter pairs, wide, NUL-terminated: "Disk images\0*.img;...\0All files\0*.*\0\0".
        let mut filter: Vec<u16> = Vec::new();
        if !filters.is_empty() {
            filter.extend(appwin::tr("filter.images").encode_utf16());
            filter.push(0);
            let pats: Vec<String> = filters
                .split('\0')
                .filter(|s| !s.is_empty())
                .map(|ext| format!("*.{ext}"))
                .collect();
            filter.extend(pats.join(";").encode_utf16());
            filter.push(0);
        }
        filter.extend(appwin::tr("filter.all").encode_utf16());
        filter.push(0);
        filter.extend("*.*".encode_utf16());
        filter.push(0);
        filter.push(0);
        let mut ofn: OPENFILENAMEW = core::mem::zeroed();
        ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = appwin::main_hwnd();
        ofn.lpstrFilter = if filter.is_empty() {
            std::ptr::null()
        } else {
            filter.as_ptr()
        };
        ofn.lpstrFile = buf.as_mut_ptr();
        ofn.nMaxFile = buf.len() as u32;
        let t = w(title);
        ofn.lpstrTitle = t.as_ptr();
        ofn.Flags = 0x80000 /* OFN_EXPLORER */ | 0x1000 /* OFN_FILEMUSTEXIST */ | 0x2 /* OFN_OVERWRITEPROMPT */;
        if theme::with_native_caption(|| GetOpenFileNameW(&mut ofn)) != 0 {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let s = String::from_utf16_lossy(&buf[..end]);
            (!s.is_empty()).then_some(s)
        } else {
            None
        }
    }
}

/// Any file of this computer.
pub fn any_file(title: &str) -> Option<String> {
    file_dialog(title, "")
}

fn ask(title_key: &'static str, seed: Answer) {
    show(
        Form {
            title_key,
            two_fields: matches!(seed, Answer::Two(..)),
            text_only: false,
            danger: false,
            names: Vec::new(),
        },
        seed,
    );
}

pub fn ask_rename(name: &str) {
    ask("dialog.rename_title", Answer::One(name.to_string()));
}

/// Hard link: the selected entry (the source, not editable) and where the
/// new name goes (its full path).
pub fn ask_hard_link(source: &str, at: &str) {
    ask(
        "dialog.hardlink_title",
        Answer::Two(source.to_string(), at.to_string()),
    );
}

/// The forms whose first field is the selected entry (shown, not edited).
fn is_source_form(title: &str) -> bool {
    matches!(title, "dialog.hardlink_title" | "xfsw.reflink_title")
}

/// Reflink copy: the selected file (the source, not editable) and the full
/// path of the copy.
pub fn ask_reflink(source: &str, at: &str) {
    ask(
        "xfsw.reflink_title",
        Answer::Two(source.to_string(), at.to_string()),
    );
}

/// Symbolic link: what it points to (the selected entry, when there is one)
/// and where it is created (its full path).
pub fn ask_symlink(target: &str, at: &str) {
    ask(
        "dialog.symlink_title",
        Answer::Two(target.to_string(), at.to_string()),
    );
}

/// Move: the folder of the volume that receives the selected entry.
pub fn ask_move(folder: &str) {
    ask("dialog.move_title", Answer::One(folder.to_string()));
}

/// A path typed by hand (image or device).
pub fn ask_path() {
    show(
        Form {
            title_key: "ui.open_path",
            two_fields: false,
            text_only: false,
            danger: false,
            names: Vec::new(),
        },
        Answer::One(String::new()),
    );
}

/// Import: the local file (with Browse) and the name inside the volume.
pub fn ask_import() {
    show(
        Form {
            title_key: "dialog.import_title",
            two_fields: true,
            text_only: false,
            danger: false,
            names: Vec::new(),
        },
        Answer::Two(String::new(), String::new()),
    );
}

/// New subvolume (btrfs): the name.
pub fn ask_new_subvolume() {
    show(
        Form {
            title_key: "dialog.new_subvolume_title",
            two_fields: false,
            text_only: false,
            danger: false,
            names: Vec::new(),
        },
        Answer::One(String::new()),
    );
}

/// New dataset (ZFS): the name and the properties (`name=value,...`); the
/// parent is the dataset at `parent`, remembered for the answer.
pub fn ask_new_dataset(parent: &str) {
    PENDING.with(|p| *p.borrow_mut() = parent.to_string());
    ask("zfs_create.new_title", Answer::Two(String::new(), String::new()));
}

/// The key of a new encryption root: asked after the new dataset dialog
/// when its properties turn encryption on.
fn ask_new_key(parent: &str, name: &str, props: &str) {
    PENDING_NEW.with(|p| *p.borrow_mut() = (parent.to_string(), name.to_string(), props.to_string()));
    ask("zfs_create.key_title", Answer::One(String::new()));
}

/// Whether the properties of a new dataset ask for encryption.
fn wants_key(props: &str) -> bool {
    props
        .split(',')
        .filter_map(|p| p.split_once('='))
        .any(|(n, v)| n.trim() == "encryption" && v.trim() != "off")
}

/// Snapshot (ZFS): the name; the dataset is at `path`.
pub fn ask_snapshot(path: &str) {
    PENDING.with(|p| *p.borrow_mut() = path.to_string());
    ask("zfs_create.snapshot_title", Answer::One(String::new()));
}

/// Clone (ZFS): the folder of the parent dataset and the name; the snapshot
/// folder is `snapshot`.
pub fn ask_clone(snapshot: &str) {
    PENDING.with(|p| *p.borrow_mut() = snapshot.to_string());
    ask("zfs_create.clone_title", Answer::Two("/".to_string(), String::new()));
}

/// The confirmation of destroying the dataset or snapshot at `path`.
pub fn confirm_destroy(path: &str, name: &str, snapshot: bool) {
    PENDING.with(|p| *p.borrow_mut() = format!("{}{path}", if snapshot { "s" } else { "d" }));
    show(
        Form {
            title_key: "zfs_create.destroy_title",
            two_fields: false,
            text_only: true,
            danger: true,
            names: vec![(name.to_string(), false)],
        },
        Answer::Cancelled,
    );
}

thread_local! {
    /// The path the open dataset dialog acts on.
    static PENDING: RefCell<String> = const { RefCell::new(String::new()) };
    /// (parent, name, properties) of the dataset whose key is being asked.
    static PENDING_NEW: RefCell<(String, String, String)> =
        const { RefCell::new((String::new(), String::new(), String::new())) };
}

/// New folder: the name.
pub fn ask_new_folder() {
    show(
        Form {
            title_key: "dialog.new_folder_title",
            two_fields: false,
            text_only: false,
            danger: false,
            names: Vec::new(),
        },
        Answer::One(String::new()),
    );
}

/// How many names the delete confirmation lists before "and N more".
const DELETE_NAMES: usize = 6;

/// The delete confirmation of these entries (name, is a folder): no fields,
/// a red button, Cancel as default, and what will be deleted listed.
pub fn confirm_delete(names: Vec<(String, bool)>) {
    show(
        Form {
            title_key: "dialog.delete_title",
            two_fields: false,
            text_only: true,
            danger: true,
            names,
        },
        Answer::Cancelled,
    );
}

/// The height of the delete confirmation for `n` entries (design pixels).
fn delete_height(n: usize) -> i32 {
    let lines = n.min(DELETE_NAMES) + usize::from(n > DELETE_NAMES);
    let count = if n > 1 { 26 } else { 0 };
    (60 + lines as i32 * 20 + count + 56).max(148)
}

/// A window title from the text of a menu command: without the "..." that
/// only announces a dialog.
fn plain_title(t: &str) -> String {
    t.trim_end_matches(['.', '\u{2026}', ' ']).to_string()
}

/// The dialog's window, centred over `owner`, its client area sized for `form`.
fn create_window(form: &Form, owner: HWND) -> Option<HWND> {
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = w(CLASS);
        shell::ensure_class(CLASS, Some(proc));
        let title = plain_title(&appwin::tr(form.title_key));
        // The client size follows the content: fields or hint, then buttons.
        let wd = theme::s(460);
        let ht = if form.text_only {
            theme::s(delete_height(form.names.len()))
        } else if form.two_fields {
            theme::s(192)
        } else {
            theme::s(130)
        };
        let hwnd = CreateWindowExW(
            0, /* a normal caption: icon and thin close button */
            cls.as_ptr(),
            w(&title).as_ptr(),
            // WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN: the paint
            // must never cover the EDITs.
            POPUP_CAPTION | WS_CLIPCHILDREN,
            0,
            0,
            wd,
            ht,
            owner,
            null_mut(),
            hinst,
            null_mut(),
        );
        if hwnd.is_null() {
            return None;
        }
        // The client area is wd x ht, in the middle of the owner and on screen.
        shell::place_centered(hwnd, owner, wd, ht);
        Some(hwnd)
    }
}

/// Sees a message of the dialog before the loop dispatches it: tracks the
/// input, moves between the painted buttons, and lets the dialog manager do
/// the rest. True when the message is dealt with.
fn dialog_message(hwnd: HWND, msg: &MSG) -> bool {
    unsafe {
        if theme::note_input(msg.message, msg.wParam) {
            // The ring of a focused button follows the last input.
            RedrawWindow(hwnd, std::ptr::null(), null_mut(), 0x81);
        }
        if msg.message == WM_KEYDOWN && key_nav(hwnd, msg.wParam as u16) {
            RedrawWindow(hwnd, std::ptr::null(), null_mut(), 0x81);
            return true;
        }
        IsDialogMessageW(hwnd, msg) != 0
    }
}

/// Hands what the dialog decided to the job that does it.
fn dispatch(form: &Form, answer: Answer) {
    use rawfscore::app::TaskOp;
    let change = |op| appwin::send_job(appwin::Job::Change(op));
    match answer {
        Answer::Cancelled => {}
        Answer::One(t) => match form.title_key {
            "ui.open_path" if !t.trim().is_empty() => {
                appwin::select_volume(t.trim().to_string(), 0);
            }
            "dialog.new_folder_title" => appwin::send_job(appwin::Job::Mkdir(t)),
            "dialog.new_subvolume_title" if !t.trim().is_empty() => {
                change(TaskOp::Subvolume(t))
            }
            "dialog.rename_title" if !t.trim().is_empty() => change(TaskOp::Rename(t)),
            "zfs_create.key_title" if !t.is_empty() => {
                let (parent, name, props) = PENDING_NEW.with(|p| std::mem::take(&mut *p.borrow_mut()));
                change(TaskOp::DatasetNew {
                    parent,
                    name,
                    props,
                    secret: t,
                })
            }
            "zfs_create.snapshot_title" if !t.trim().is_empty() => {
                let path = PENDING.with(|p| p.borrow().clone());
                change(TaskOp::DatasetSnapshot {
                    path,
                    name: t,
                    recursive: false,
                })
            }
            "dialog.move_title" if !t.trim().is_empty() => {
                let folder = t.trim().replace('\\', "/");
                if !appwin::with_app(|app| app.folder_exists(&folder)) {
                    crate::msgbox::info(
                        crate::draw::Shape::Warn,
                        &appwin::tr("status.no_folder"),
                    );
                } else if appwin::several_marked() {
                    // every marked row goes
                    let names = appwin::acted_entries()
                        .into_iter()
                        .map(|(n, _)| n)
                        .collect();
                    change(TaskOp::MoveMany { names, folder });
                } else {
                    change(TaskOp::Rename(folder));
                }
            }
            _ => {}
        },
        Answer::Two(first, second) => match form.title_key {
            "zfs_create.new_title" if !first.trim().is_empty() => {
                let parent = PENDING.with(|p| p.borrow().clone());
                if wants_key(&second) {
                    ask_new_key(&parent, &first, &second);
                } else {
                    change(TaskOp::DatasetNew {
                        parent,
                        name: first,
                        props: second,
                        secret: String::new(),
                    })
                }
            }
            "zfs_create.clone_title" if !second.trim().is_empty() => {
                let snapshot = PENDING.with(|p| p.borrow().clone());
                change(TaskOp::DatasetClone {
                    snapshot,
                    parent: first,
                    name: second,
                })
            }
            "dialog.hardlink_title" => {
                if !second.trim().is_empty() {
                    change(TaskOp::HardLink(second));
                }
            }
            "xfsw.reflink_title" => {
                if !second.trim().is_empty() {
                    change(TaskOp::Reflink(second));
                }
            }
            "dialog.symlink_title" => {
                if !first.is_empty() && !second.trim().is_empty() {
                    change(TaskOp::Symlink {
                        target: first,
                        name: second,
                    });
                }
            }
            // Import: local may come from the Browse dialog of this
            // session; both fields go to the job.
            _ => appwin::send_job(appwin::Job::Import(first, second)),
        },
        Answer::Confirmed if form.title_key == "zfs_create.destroy_title" => {
            let p = PENDING.with(|p| p.borrow().clone());
            let (snap, path) = p.split_at(1.min(p.len()));
            change(TaskOp::DatasetDestroy {
                path: path.to_string(),
                recursive: snap == "d",
            });
        }
        Answer::Confirmed => {
            let names = form.names.iter().map(|n| n.0.clone()).collect();
            appwin::send_job(appwin::Job::DeleteMany(names));
        }
    }
}

fn show(form: Form, seed: Answer) {
    unsafe {
        let owner = {
            let a = GetForegroundWindow();
            if a.is_null() { appwin::main_hwnd() } else { a }
        };
        let Some(hwnd) = create_window(&form, owner) else {
            return;
        };
        // The EDITs (borderless; the box around them is painted).
        // The key of a new encryption root is typed hidden.
        let style = if form.title_key == "zfs_create.key_title" { ES_PASSWORD as u32 } else { 0 };
        let make_edit = |id: i32, text: &str| shell::create_edit(hwnd, id, text, style);
        let seed_text1 = match &seed {
            Answer::One(t) => t.clone(),
            Answer::Two(t, _) => t.clone(),
            _ => String::new(),
        };
        let seed_text2 = match &seed {
            Answer::Two(_, n) => n.clone(),
            _ => String::new(),
        };
        if !form.text_only {
            make_edit(ID_EDIT1, &seed_text1);
            if form.two_fields {
                make_edit(ID_EDIT2, &seed_text2);
            }
        }
        STATE.with(|s| {
            *s.borrow_mut() = DialogState {
                result: None,
                done: false,
                hwnd: hwnd as isize,
                btn_ok: RECT::default(),
                btn_cancel: RECT::default(),
                btn_browse: RECT::default(),
                hot: 0,
                // The delete confirmation starts on Cancel, its default.
                vfocus: if form.text_only { 2 } else { 0 },
                names: form.names.clone(),
                danger: form.danger,
                title: form.title_key,
            };
        });
        place_edits(hwnd, browse_of(form.title_key).map(|b| b.0));
        // The controls exist now: they get the theme (the window and its
        // caption icon got theirs when it was placed).
        theme::skin(hwnd);
        let first = GetDlgItem(hwnd, ID_EDIT1);
        if is_source_form(form.title_key) && !first.is_null() {
            // The source is the selected entry: shown, not edited.
            SendMessageW(first, 0xCF /* EM_SETREADONLY */, 1, 0);
        }
        let focus = if is_source_form(form.title_key) {
            GetDlgItem(hwnd, ID_EDIT2)
        } else {
            first
        };
        shell::run_modal(
            hwnd,
            owner,
            if focus.is_null() { hwnd } else { focus },
            || !STATE.with(|s| s.borrow().done),
            |m| dialog_message(hwnd, m),
        );
        let answer = STATE
            .with(|s| s.borrow_mut().result.take())
            .unwrap_or(Answer::Cancelled);
        DestroyWindow(hwnd);
        dispatch(&form, answer);
    }
}

/// Where the keyboard focus can be: a field, or one of the painted buttons.
#[derive(Clone, Copy, PartialEq)]
enum Slot {
    Edit(i32),
    Browse,
    Cancel,
    Ok,
}

/// The focus order: the fields (Browse after the one it belongs to), then
/// Cancel and OK.
fn slots(hwnd: HWND) -> Vec<Slot> {
    let browsing = browse_of(STATE.with(|s| s.borrow().title)).map(|b| b.0);
    let mut out = Vec::new();
    for (index, id) in [ID_EDIT1, ID_EDIT2].into_iter().enumerate() {
        if unsafe { GetDlgItem(hwnd, id) }.is_null() {
            continue;
        }
        out.push(Slot::Edit(id));
        if browsing == Some(index) {
            out.push(Slot::Browse);
        }
    }
    out.push(Slot::Cancel);
    out.push(Slot::Ok);
    out
}

/// Tab and Shift+Tab move through `slots`; Enter or Space presses the
/// painted button that has the focus. True when the key was used.
fn key_nav(hwnd: HWND, vk: u16) -> bool {
    let at = STATE.with(|s| s.borrow().vfocus);
    match vk {
        0x09 => {
            let order = slots(hwnd);
            let now = match at {
                1 => Slot::Ok,
                2 => Slot::Cancel,
                3 => Slot::Browse,
                _ => {
                    let f = unsafe { GetFocus() };
                    order
                        .iter()
                        .copied()
                        .find(|sl| matches!(sl, Slot::Edit(id) if unsafe { GetDlgItem(hwnd, *id) } == f))
                        .unwrap_or(order[0])
                }
            };
            let pos = order.iter().position(|sl| *sl == now).unwrap_or(0);
            let back = unsafe {
                GetKeyState(0x10 /* VK_SHIFT */)
            } < 0;
            let next = order[(pos + if back { order.len() - 1 } else { 1 }) % order.len()];
            match next {
                Slot::Edit(id) => {
                    STATE.with(|s| s.borrow_mut().vfocus = 0);
                    unsafe {
                        let edit = GetDlgItem(hwnd, id);
                        SetFocus(edit);
                        SendMessageW(edit, 0xB1 /* EM_SETSEL */, 0, -1);
                    }
                }
                other => {
                    let n = match other {
                        Slot::Ok => 1,
                        Slot::Cancel => 2,
                        _ => 3,
                    };
                    STATE.with(|s| s.borrow_mut().vfocus = n);
                    // The window itself holds the focus, so the field lets go.
                    unsafe { SetFocus(hwnd) };
                }
            }
            true
        }
        0x0D | 0x20 if at != 0 => {
            match at {
                1 => finish(accept(hwnd)),
                2 => finish(Answer::Cancelled),
                _ => unsafe {
                    SendMessageW(hwnd, WM_COMMAND, ID_BROWSE as usize, 0);
                },
            }
            true
        }
        _ => false,
    }
}

/// The box of the first or second field, in a client area `right` wide.
fn field_box(index: i32, browsing: Option<usize>, right: i32) -> RECT {
    let top = theme::s(32) + index * theme::s(62);
    // The first of two fields leaves room for the Browse button.
    let browse = if browsing == Some(index as usize) {
        theme::s(96)
    } else {
        0
    };
    RECT {
        left: theme::s(16),
        top,
        right: right - theme::s(16) - browse,
        bottom: top + theme::s(32),
    }
}

fn place_edits(hwnd: HWND, browsing: Option<usize>) {
    unsafe {
        let mut rc = RECT::default();
        GetClientRect(hwnd, &mut rc);
        for (index, id) in [ID_EDIT1, ID_EDIT2].into_iter().enumerate() {
            let edit = GetDlgItem(hwnd, id);
            if edit.is_null() {
                continue;
            }
            let b = field_box(index as i32, browsing, rc.right);
            MoveWindow(
                edit,
                b.left + theme::s(10),
                b.top + theme::s(7),
                b.right - b.left - theme::s(20),
                theme::s(20),
                1,
            );
        }
    }
}

fn edit_text(id: i32) -> String {
    unsafe {
        let h = GetDlgItem(STATE.with(|s| s.borrow().hwnd) as HWND, id as i32);
        if h.is_null() {
            return String::new();
        }
        let len = SendMessageW(h, WM_GETTEXTLENGTH, 0, 0) as usize;
        let mut buf = vec![0u16; len + 1];
        SendMessageW(h, WM_GETTEXT, (len + 1) as usize, buf.as_mut_ptr() as isize);
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }
}

/// The Browse button: the file dialog, or the folder chooser of the volume.
fn browse(hwnd: HWND) {
    let title = STATE.with(|s| s.borrow().title);
    let Some((at, kind)) = browse_of(title) else {
        return;
    };
    let id = if at == 0 { ID_EDIT1 } else { ID_EDIT2 };
    let field = unsafe { GetDlgItem(hwnd, id) };
    if field.is_null() {
        return;
    }
    let chosen = match kind {
        Browse::AnyFile => any_file(&appwin::tr("dialog.import_title")),
        Browse::Image => open_image_dialog(),
        Browse::Folder => {
            // The menu opens under the Browse button.
            let b = STATE.with(|s| s.borrow().btn_browse);
            let mut pt = windows_sys::Win32::Foundation::POINT {
                x: b.left,
                y: b.bottom,
            };
            unsafe { ClientToScreen(hwnd, &mut pt) };
            let typed = edit_text(id).trim().replace('\\', "/");
            // A link is made in the folder of the typed path; a move goes to it.
            let (start, name) = if at == 1 {
                match typed.rsplit_once('/') {
                    Some(("", n)) => ("/".to_string(), n.to_string()),
                    Some((d, n)) => (d.to_string(), n.to_string()),
                    None => ("/".to_string(), typed.clone()),
                }
            } else {
                (typed.clone(), String::new())
            };
            crate::menu::set_owner(hwnd);
            let folder = crate::folderpick::pick(&start, pt.x, pt.y, theme::s(280));
            crate::menu::set_owner(appwin::main_hwnd());
            folder.map(|f| {
                if at == 1 {
                    if f == "/" {
                        format!("/{name}")
                    } else {
                        format!("{f}/{name}")
                    }
                } else {
                    f
                }
            })
        }
    };
    if let Some(p) = chosen {
        unsafe { SetWindowTextW(field, w(&p).as_ptr()) };
        unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
    }
}

/// The answer of the OK button: delete confirmation, one field or two.
fn accept(hwnd: HWND) -> Answer {
    unsafe {
        if GetDlgItem(hwnd, ID_EDIT1).is_null() {
            Answer::Confirmed
        } else if GetDlgItem(hwnd, ID_EDIT2).is_null() {
            let t = edit_text(ID_EDIT1);
            if STATE.with(|s| s.borrow().title) == "zfs_create.key_title" {
                // The typed key leaves the field as soon as it is read.
                SetWindowTextW(GetDlgItem(hwnd, ID_EDIT1), w("").as_ptr());
            }
            Answer::One(t)
        } else {
            Answer::Two(edit_text(ID_EDIT1), edit_text(ID_EDIT2))
        }
    }
}

/// Enter: in the delete confirmation the default is Cancel.
fn keyboard_accept(hwnd: HWND) -> Answer {
    match accept(hwnd) {
        Answer::Confirmed => Answer::Cancelled,
        other => other,
    }
}

fn finish(a: Answer) {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        if s.done {
            return;
        }
        s.result = Some(a);
        s.done = true;
    });
}

/// "3 files", "2 folders" or "5 items (2 folders, 3 files)", worded by `tr`.
pub fn kind_count(tr: impl Fn(&str) -> String, dirs: usize, files: usize) -> String {
    if dirs == 0 {
        tr("dialog.props_n_files").replace("{0}", &files.to_string())
    } else if files == 0 {
        tr("dialog.props_n_dirs").replace("{0}", &dirs.to_string())
    } else {
        tr("dialog.props_n_mixed")
            .replace("{0}", &(dirs + files).to_string())
            .replace("{1}", &dirs.to_string())
            .replace("{2}", &files.to_string())
    }
}

fn paint(hwnd: HWND) {
    unsafe {
        shell::paint_page(hwnd, |dc, g, pal, f, rc| {
        appwin::with_app(|app| {
            let st_hot = STATE.with(|s| s.borrow().hot);
            let vfocus = STATE.with(|s| s.borrow().vfocus);
            let danger = STATE.with(|s| s.borrow().danger);
            let title = STATE.with(|s| s.borrow().title);
            let browse = browse_of(title);
            let (label1_key, label2_key, ok_key) = labels(title);
            let text_only = GetDlgItem(hwnd, ID_EDIT1).is_null();
            if !text_only {
                let fields = [(ID_EDIT1, label1_key), (ID_EDIT2, label2_key)];
                for (index, (id, key)) in fields.into_iter().enumerate() {
                    let edit = GetDlgItem(hwnd, id);
                    if edit.is_null() {
                        continue;
                    }
                    let b = field_box(index as i32, browse.map(|b| b.0), rc.right);
                    let label = RECT {
                        left: b.left,
                        top: b.top - theme::s(20),
                        right: b.right,
                        bottom: b.top,
                    };
                    theme::text(dc, &app.lang.tr(key), &label, f.small, pal.dim, 0);
                    let line = if GetFocus() == edit {
                        pal.accent
                    } else {
                        pal.btn_line
                    };
                    g.round(&b, theme::s(6), Some(pal.card), Some(line));
                }
                // The Browse button (Import only).
                if let Some((at, _)) = browse {
                    let first = field_box(at as i32, Some(at), rc.right);
                    let bb = RECT {
                        left: first.right + theme::s(8),
                        top: first.top,
                        right: rc.right - theme::s(16),
                        bottom: first.bottom,
                    };
                    STATE.with(|s| s.borrow_mut().btn_browse = bb);
                    theme::button(
                        dc,
                        &g,
                        &pal,
                        &f,
                        &bb,
                        "…",
                        theme::Kind::Secondary,
                        theme::BtnState {
                            hot: st_hot == 3,
                            focus: vfocus == 3,
                            enabled: true,
                        },
                    );
                }
            } else if danger {
                // The question, then what is about to be deleted: every entry
                // up to a few, "and N more", and the count when several.
                let names = STATE.with(|s| s.borrow().names.clone());
                let hr = RECT {
                    left: theme::s(16),
                    top: theme::s(16),
                    right: rc.right - theme::s(16),
                    bottom: theme::s(56),
                };
                let hint = if STATE.with(|s| s.borrow().title) == "zfs_create.destroy_title" {
                    "zfs_create.destroy_hint"
                } else {
                    "dialog.delete_hint"
                };
                theme::paragraph_cut(dc, &app.lang.tr(hint), &hr, f.lead, pal.ink);
                let mut y = theme::s(60);
                let line = |y: i32| RECT {
                    left: theme::s(16),
                    top: y,
                    right: rc.right - theme::s(16),
                    bottom: y + theme::s(20),
                };
                for (name, dir) in names.iter().take(DELETE_NAMES) {
                    let shown = if *dir {
                        format!("{name}/")
                    } else {
                        name.clone()
                    };
                    theme::text(dc, &shown, &line(y), f.lead, pal.ink, 0);
                    theme::tips_if_cut(dc, &shown, &line(y), f.lead);
                    y += theme::s(20);
                }
                if names.len() > DELETE_NAMES {
                    let more = app
                        .lang
                        .tr("dialog.props_more")
                        .replace("{0}", &(names.len() - DELETE_NAMES).to_string());
                    theme::text(dc, &more, &line(y), f.lead, pal.dim, 0);
                    y += theme::s(20);
                }
                if names.len() > 1 {
                    let dirs = names.iter().filter(|n| n.1).count();
                    let files = names.len() - dirs;
                    let count = kind_count(|k| app.lang.tr(k), dirs, files);
                    theme::text(dc, &count, &line(y + theme::s(6)), f.small, pal.dim, 0);
                }
            }
            // The buttons, right-aligned.
            let by = rc.bottom - theme::s(48);
            let ok_label = app.lang.tr(ok_key);
            let ok_r = RECT {
                left: rc.right - theme::s(16) - theme::s(120),
                top: by,
                right: rc.right - theme::s(16),
                bottom: by + theme::s(34),
            };
            STATE.with(|s| s.borrow_mut().btn_ok = ok_r);
            let kind = if danger {
                theme::Kind::Danger
            } else {
                theme::Kind::Primary
            };
            theme::button(
                dc,
                &g,
                &pal,
                &f,
                &ok_r,
                &ok_label,
                kind,
                theme::BtnState {
                    hot: st_hot == 1,
                    focus: vfocus == 1,
                    enabled: true,
                },
            );
            let cancel_label = app.lang.tr("label.cancel");
            let cancel_r = RECT {
                left: ok_r.left - theme::s(8) - theme::s(110),
                top: by,
                right: ok_r.left - theme::s(8),
                bottom: by + theme::s(34),
            };
            STATE.with(|s| s.borrow_mut().btn_cancel = cancel_r);
            theme::button(
                dc,
                &g,
                &pal,
                &f,
                &cancel_r,
                &cancel_label,
                theme::Kind::Secondary,
                theme::BtnState {
                    hot: st_hot == 2,
                    focus: vfocus == 2,
                    enabled: true,
                },
            );
        });
                });
    }
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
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
            WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
                let pal = Pal::get();
                shell::control_colors(wp as HDC, &pal, pal.ink) as LRESULT
            }
            WM_CLOSE => {
                finish(Answer::Cancelled);
                0
            }
            WM_COMMAND => {
                // EN_SETFOCUS / EN_KILLFOCUS: the box outline follows.
                if matches!((wp >> 16) & 0xffff, 0x100 | 0x200) {
                    if (wp >> 16) & 0xffff == 0x100 {
                        // A field took the focus (a click): no painted button has it.
                        STATE.with(|s| s.borrow_mut().vfocus = 0);
                    }
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
                match wp & 0xffff {
                    x if x == ID_BROWSE as usize => browse(hwnd),
                    1 => finish(keyboard_accept(hwnd)),
                    2 => finish(Answer::Cancelled),
                    _ => {}
                }
                0
            }
            WM_KEYDOWN => {
                match wp as u16 {
                    0x1B => finish(Answer::Cancelled), // Esc
                    0x0D => finish(keyboard_accept(hwnd)),
                    _ => {}
                }
                0
            }
            WM_LBUTTONDOWN => {
                let (x, y) = crate::util::xy(lp);
                let in_r = |r: &RECT| x >= r.left && x < r.right && y >= r.top && y < r.bottom;
                let (ok_r, cancel_r, browse_r) = STATE.with(|s| {
                    let s = s.borrow();
                    (s.btn_ok, s.btn_cancel, s.btn_browse)
                });
                if in_r(&ok_r) {
                    finish(accept(hwnd));
                } else if in_r(&cancel_r) {
                    finish(Answer::Cancelled);
                } else if browse_r.right > browse_r.left && in_r(&browse_r) {
                    SendMessageW(hwnd, WM_COMMAND, ID_BROWSE as usize, 0);
                }
                0
            }
            WM_MOUSEMOVE => {
                let (x, y) = crate::util::xy(lp);
                let in_r = |r: &RECT| x >= r.left && x < r.right && y >= r.top && y < r.bottom;
                let h = STATE.with(|s| {
                    let s = s.borrow();
                    if in_r(&s.btn_ok) {
                        1
                    } else if in_r(&s.btn_cancel) {
                        2
                    } else if s.btn_browse.right > s.btn_browse.left && in_r(&s.btn_browse) {
                        3
                    } else {
                        0
                    }
                });
                theme::tips_hover(hwnd, x, y);
                if STATE.with(|s| s.borrow().hot) != h {
                    STATE.with(|s| s.borrow_mut().hot = h);
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
                0
            }
            WM_ACTIVATE => 0,
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }
}
