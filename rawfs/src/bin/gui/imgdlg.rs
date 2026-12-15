//! The "Create disk image" dialog, in the program's own form: what to copy
//! (a drop-down with the open volume, the open source, every disk and the
//! Windows volumes on them, or any file), the image file (with the save
//! dialog of Windows), the verify switch and the split-into-parts switch with
//! its size in MiB. It works from the start page: nothing has to be open.
//! The copy itself runs in the worker thread of `appwin::start_image`.
use crate::appwin;
use crate::menu;
use crate::shell;
use crate::theme::{self, Pal};
use crate::util::{inside, w, xy, POPUP_CAPTION};
use core::cell::RefCell;
use core::ptr::null_mut;
use rawfscore::app::ImageChoice;
use rawfscore::imaging::ImageOptions;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::Dialogs::{GetSaveFileNameW, OPENFILENAMEW};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, GetFocus, GetKeyState, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const CLASS: &str = "RawFSManagerImage";
const ID_DEST: i32 = 400;
const ID_SPLIT: i32 = 401;
/// The red of a message about what is wrong in the form.
const RED: u32 = 0xC4_2B_1C;

/// What the dialog asks the worker to do.
pub struct Request {
    /// Source path.
    pub path: String,
    /// First byte of the range inside the source.
    pub base: u64,
    /// Length of the range (0: to the end).
    pub len: u64,
    /// The image file.
    pub dest: String,
    /// Verify and split.
    pub opts: ImageOptions,
}

/// Where the keyboard focus can be, in Tab order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Slot {
    Source,
    Dest,
    Browse,
    Verify,
    Split,
    SplitSize,
    Cancel,
    Ok,
}

const ORDER: [Slot; 8] = [
    Slot::Source,
    Slot::Dest,
    Slot::Browse,
    Slot::Verify,
    Slot::Split,
    Slot::SplitSize,
    Slot::Cancel,
    Slot::Ok,
];

#[derive(Default)]
struct Rects {
    source: RECT,
    dest: RECT,
    browse: RECT,
    verify: RECT,
    split: RECT,
    split_box: RECT,
    cancel: RECT,
    ok: RECT,
}

struct St {
    hwnd: isize,
    choices: Vec<ImageChoice>,
    /// The choice made (an index of `choices`, or `custom`).
    picked: Option<usize>,
    custom: Option<ImageChoice>,
    verify: bool,
    split: bool,
    focus: Slot,
    hot: Option<Slot>,
    rects: Rects,
    /// What is wrong with the form, painted above the buttons.
    error: String,
    /// The file name the program put in the box itself.
    auto_name: String,
    /// The name the save dialog returned (it asked about replacing it).
    confirmed: String,
    done: bool,
    accepted: bool,
}

thread_local! {
    static ST: RefCell<Option<St>> = const { RefCell::new(None) };
}

fn with<R>(f: impl FnOnce(&mut St) -> R) -> Option<R> {
    ST.with(|s| s.borrow_mut().as_mut().map(f))
}

/// The choice in force.
fn current(s: &St) -> Option<ImageChoice> {
    match (s.picked, &s.custom) {
        (Some(i), _) => s.choices.get(i).cloned(),
        (None, Some(c)) => Some(c.clone()),
        _ => None,
    }
}

/// Where the name of a new image starts: the Documents folder of the user.
fn default_folder() -> String {
    std::env::var("USERPROFILE")
        .ok()
        .map(|p| std::path::Path::new(&p).join("Documents"))
        .filter(|p| p.is_dir())
        .map_or_else(String::new, |p| p.to_string_lossy().into_owned())
}

fn edit_text(hwnd: HWND, id: i32) -> String {
    unsafe {
        let h = GetDlgItem(hwnd, id);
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

fn set_edit(hwnd: HWND, id: i32, text: &str) {
    unsafe { SetWindowTextW(GetDlgItem(hwnd, id), w(text).as_ptr()) };
}

/// Asks what to copy and where to; `None` when the dialog was cancelled.
pub fn ask() -> Option<Request> {
    let choices = appwin::with_app(|a| a.image_choices());
    // The open volume is the natural first choice, else the open source.
    let picked = (!choices.is_empty()).then_some(0);
    ST.with(|s| {
        *s.borrow_mut() = Some(St {
            hwnd: 0,
            choices,
            picked,
            custom: None,
            verify: true,
            split: false,
            focus: Slot::Dest,
            hot: None,
            rects: Rects::default(),
            error: String::new(),
            auto_name: String::new(),
            confirmed: String::new(),
            done: false,
            accepted: false,
        });
    });
    let request = run();
    ST.with(|s| *s.borrow_mut() = None);
    request
}

fn run() -> Option<Request> {
    unsafe {
        let owner = {
            let a = GetForegroundWindow();
            if a.is_null() { appwin::main_hwnd() } else { a }
        };
        shell::ensure_class(CLASS, Some(proc));
        let (wd, ht) = (theme::s(520), theme::s(318));
        let title = appwin::tr("img_lock.title").trim_end_matches(['.', '\u{2026}', ' ']).to_string();
        let hwnd = CreateWindowExW(
            0,
            w(CLASS).as_ptr(),
            w(&title).as_ptr(),
            // WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN
            POPUP_CAPTION | WS_CLIPCHILDREN,
            0,
            0,
            wd,
            ht,
            owner,
            null_mut(),
            GetModuleHandleW(std::ptr::null()),
            null_mut(),
        );
        if hwnd.is_null() {
            return None;
        }
        shell::place_centered(hwnd, owner, wd, ht);
        with(|s| s.hwnd = hwnd as isize);
        shell::create_edit(hwnd, ID_DEST, "", 0);
        shell::create_edit(hwnd, ID_SPLIT, "1024", 0x2000 /* ES_NUMBER */);
        EnableWindow(GetDlgItem(hwnd, ID_SPLIT), 0);
        place_edits(hwnd);
        theme::skin(hwnd);
        suggest_name(hwnd);
        let first = GetDlgItem(hwnd, ID_DEST);
        shell::run_modal(
            hwnd,
            owner,
            first,
            || !with(|s| s.done).unwrap_or(true),
            |m| dialog_message(hwnd, m),
        );
        let request = if with(|s| s.accepted).unwrap_or(false) { build(hwnd) } else { None };
        DestroyWindow(hwnd);
        request
    }
}

/// The request of the form as it stands (checked by `accept` already).
fn build(hwnd: HWND) -> Option<Request> {
    let choice = with(|s| current(s)).flatten()?;
    let (verify, split) = with(|s| (s.verify, s.split))?;
    let mib = edit_text(hwnd, ID_SPLIT).trim().parse::<u64>().unwrap_or(0);
    Some(Request {
        path: choice.path,
        base: choice.base,
        len: choice.len,
        dest: edit_text(hwnd, ID_DEST).trim().to_string(),
        opts: ImageOptions { verify, split_mib: if split { mib } else { 0 } },
    })
}

/// Puts `<folder>\<name>.img` in the file box when the box is empty or still
/// holds the name the program chose for the last source.
fn suggest_name(hwnd: HWND) {
    let Some((choice, auto)) = with(|s| (current(s), s.auto_name.clone())) else {
        return;
    };
    let Some(choice) = choice else { return };
    let typed = edit_text(hwnd, ID_DEST);
    if !typed.trim().is_empty() && typed != auto {
        return;
    }
    let name = rawfscore::imaging::default_image_name(&choice.stem);
    let folder = std::path::Path::new(typed.trim())
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(default_folder);
    let full = if folder.is_empty() {
        name
    } else {
        std::path::Path::new(&folder).join(name).to_string_lossy().into_owned()
    };
    set_edit(hwnd, ID_DEST, &full);
    with(|s| s.auto_name = full);
}

/// The boxes of the form in a client area `right` wide.
fn layout(right: i32, bottom: i32) -> Rects {
    let (l, r) = (theme::s(16), right - theme::s(16));
    let row = |top: i32, h: i32| RECT { left: l, top, right: r, bottom: top + h };
    let source = row(theme::s(36), theme::s(32));
    let mut dest = row(theme::s(106), theme::s(32));
    let browse = RECT { left: r - theme::s(88), top: dest.top, right: r, bottom: dest.bottom };
    dest.right = browse.left - theme::s(8);
    let verify = row(theme::s(150), theme::s(28));
    let split = RECT { left: l, top: theme::s(184), right: l + theme::s(300), bottom: theme::s(212) };
    let split_box = RECT {
        left: l + theme::s(310),
        top: theme::s(182),
        right: l + theme::s(400),
        bottom: theme::s(214),
    };
    let by = bottom - theme::s(48);
    let ok = RECT { left: r - theme::s(140), top: by, right: r, bottom: by + theme::s(34) };
    let cancel = RECT { left: ok.left - theme::s(8) - theme::s(110), top: by, right: ok.left - theme::s(8), bottom: by + theme::s(34) };
    Rects { source, dest, browse, verify, split, split_box, cancel, ok }
}

fn place_edits(hwnd: HWND) {
    unsafe {
        let mut rc = RECT::default();
        GetClientRect(hwnd, &mut rc);
        let r = layout(rc.right, rc.bottom);
        for (id, b) in [(ID_DEST, r.dest), (ID_SPLIT, r.split_box)] {
            MoveWindow(
                GetDlgItem(hwnd, id),
                b.left + theme::s(10),
                b.top + theme::s(7),
                b.right - b.left - theme::s(20),
                theme::s(20),
                1,
            );
        }
    }
}

fn slot_enabled(s: &St, slot: Slot) -> bool {
    slot != Slot::SplitSize || s.split
}

/// The slot that has the keyboard focus now.
fn focused(hwnd: HWND) -> Slot {
    unsafe {
        let f = GetFocus();
        if f == GetDlgItem(hwnd, ID_DEST) {
            return Slot::Dest;
        }
        if f == GetDlgItem(hwnd, ID_SPLIT) {
            return Slot::SplitSize;
        }
    }
    with(|s| s.focus).unwrap_or(Slot::Ok)
}

fn focus_slot(hwnd: HWND, slot: Slot) {
    unsafe {
        match slot {
            Slot::Dest | Slot::SplitSize => {
                let edit = GetDlgItem(hwnd, if slot == Slot::Dest { ID_DEST } else { ID_SPLIT });
                SetFocus(edit);
                SendMessageW(edit, 0xB1 /* EM_SETSEL */, 0, -1);
            }
            _ => {
                with(|s| s.focus = slot);
                SetFocus(hwnd);
            }
        }
        InvalidateRect(hwnd, std::ptr::null(), 0);
    }
}

/// Tab moves through the slots; Space and Enter press the painted one that
/// has the focus. True when the key was used.
fn dialog_message(hwnd: HWND, msg: &MSG) -> bool {
    unsafe {
        if theme::note_input(msg.message, msg.wParam) {
            RedrawWindow(hwnd, std::ptr::null(), null_mut(), 0x81);
        }
        if msg.message == WM_KEYDOWN {
            let vk = msg.wParam as u16;
            if vk == 0x09 {
                let now = focused(hwnd);
                let at = ORDER.iter().position(|s| *s == now).unwrap_or(0);
                let back = GetKeyState(0x10 /* VK_SHIFT */) < 0;
                let mut next = at;
                for _ in 0..ORDER.len() {
                    next = (next + if back { ORDER.len() - 1 } else { 1 }) % ORDER.len();
                    if with(|s| slot_enabled(s, ORDER[next])).unwrap_or(true) {
                        break;
                    }
                }
                focus_slot(hwnd, ORDER[next]);
                return true;
            }
            let on_edit = matches!(focused(hwnd), Slot::Dest | Slot::SplitSize);
            if (vk == 0x0D || vk == 0x20) && !on_edit {
                press(hwnd, focused(hwnd));
                return true;
            }
            if vk == 0x1B {
                with(|s| s.done = true);
                return true;
            }
            if vk == 0x0D {
                accept(hwnd);
                return true;
            }
        }
        IsDialogMessageW(hwnd, msg) != 0
    }
}

/// What pressing a painted control does.
fn press(hwnd: HWND, slot: Slot) {
    match slot {
        Slot::Source => pick_source(hwnd),
        Slot::Browse => browse(hwnd),
        Slot::Verify => {
            with(|s| s.verify = !s.verify);
        }
        Slot::Split => {
            let on = with(|s| {
                s.split = !s.split;
                s.split
            })
            .unwrap_or(false);
            unsafe { EnableWindow(GetDlgItem(hwnd, ID_SPLIT), on as i32) };
        }
        Slot::Cancel => {
            with(|s| s.done = true);
        }
        Slot::Ok => accept(hwnd),
        Slot::Dest | Slot::SplitSize => {}
    }
    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
}

/// The drop-down of sources.
fn pick_source(hwnd: HWND) {
    let (labels, picked, custom) = with(|s| {
        (s.choices.iter().map(|c| c.label.clone()).collect::<Vec<_>>(), s.picked, s.custom.clone())
    })
    .unwrap_or_default();
    let mut items: Vec<menu::Item> = labels
        .iter()
        .enumerate()
        .map(|(i, l)| menu::Item::new(l).checked(picked == Some(i)))
        .collect();
    if !items.is_empty() {
        items.push(menu::Item::sep());
    }
    let other_at = items.len();
    let other = match &custom {
        Some(c) => format!("{} ({})", appwin::tr("img_lock.src_other"), c.label),
        None => appwin::tr("img_lock.src_other"),
    };
    items.push(menu::Item::new(&other).checked(picked.is_none() && custom.is_some()));
    let r = with(|s| s.rects.source).unwrap_or_default();
    let mut pt = windows_sys::Win32::Foundation::POINT { x: r.left, y: r.bottom };
    unsafe { ClientToScreen(hwnd, &mut pt) };
    menu::set_owner(hwnd);
    let chosen = menu::pick_hot(items, pt.x, pt.y, r.right - r.left, picked);
    menu::set_owner(appwin::main_hwnd());
    match chosen {
        Some(i) if i == other_at => {
            if let Some(path) = crate::dialogs::open_image_dialog() {
                let stem = std::path::Path::new(&path)
                    .file_stem()
                    .map_or_else(|| "disk".to_string(), |s| s.to_string_lossy().into_owned());
                let choice = ImageChoice { label: path.clone(), path, base: 0, len: 0, stem };
                with(|s| {
                    s.custom = Some(choice);
                    s.picked = None;
                });
            }
        }
        Some(i) if i < labels.len() => {
            with(|s| s.picked = Some(i));
        }
        _ => return,
    }
    suggest_name(hwnd);
    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
}

/// The save dialog of Windows for the image file.
fn browse(hwnd: HWND) {
    unsafe {
        let mut buf = [0u16; 1024];
        let typed: Vec<u16> = edit_text(hwnd, ID_DEST).trim().encode_utf16().collect();
        let n = typed.len().min(buf.len() - 1);
        buf[..n].copy_from_slice(&typed[..n]);
        // "Disk images (*.img)\0*.img\0All files\0*.*\0\0"
        let mut filter: Vec<u16> = Vec::new();
        for part in [appwin::tr("img_lock.filter_img"), "*.img".to_string(), appwin::tr("filter.all"), "*.*".to_string()] {
            filter.extend(part.encode_utf16());
            filter.push(0);
        }
        filter.push(0);
        let title = w(&appwin::tr("img_lock.save_title"));
        let ext = w("img");
        let mut ofn: OPENFILENAMEW = core::mem::zeroed();
        ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = hwnd;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = buf.as_mut_ptr();
        ofn.nMaxFile = buf.len() as u32;
        ofn.lpstrTitle = title.as_ptr();
        ofn.lpstrDefExt = ext.as_ptr();
        // OFN_EXPLORER | OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR
        ofn.Flags = 0x80000 | 0x2 | 0x800 | 0x8;
        if theme::with_native_caption(|| GetSaveFileNameW(&mut ofn)) != 0 {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let path = String::from_utf16_lossy(&buf[..end]);
            if !path.is_empty() {
                set_edit(hwnd, ID_DEST, &path);
                with(|s| s.confirmed = path);
            }
        }
    }
}

/// OK: the form is checked; what is wrong is said in red and the dialog stays.
fn accept(hwnd: HWND) {
    let dest = edit_text(hwnd, ID_DEST).trim().to_string();
    let mib_text = edit_text(hwnd, ID_SPLIT);
    let problem = with(|s| {
        if current(s).is_none() {
            return Some("img_lock.err_no_source");
        }
        if dest.is_empty() {
            return Some("img_lock.err_no_dest");
        }
        if s.split && mib_text.trim().parse::<u64>().unwrap_or(0) == 0 {
            return Some("img_lock.err_bad_split");
        }
        None
    })
    .flatten();
    if let Some(key) = problem {
        with(|s| s.error = appwin::tr(key));
        unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
        return;
    }
    // A name typed by hand is asked about; the save dialog asked already.
    let known = with(|s| s.confirmed == dest).unwrap_or(false);
    if !known && std::path::Path::new(&dest).exists() && !crate::msgbox::confirm(&appwin::tr("img_lock.confirm_replace")) {
        return;
    }
    with(|s| {
        s.accepted = true;
        s.done = true;
    });
}

fn paint(hwnd: HWND) {
    shell::paint_page(hwnd, |dc, g, pal, f, rc| {
        let r = layout(rc.right, rc.bottom);
        with(|s| s.rects = layout(rc.right, rc.bottom));
        let Some((choice, verify, split, focus, hot, error)) =
            with(|s| (current(s), s.verify, s.split, s.focus, s.hot, s.error.clone()))
        else {
            return;
        };
        let ring = |slot: Slot| theme::keyboard_used() && focus == slot && unsafe { GetFocus() } == hwnd;
        let label = |text: &str, b: &RECT| {
            let at = RECT { left: b.left, top: b.top - theme::s(20), right: b.right, bottom: b.top };
            theme::text(dc, text, &at, f.small, pal.dim, 0);
        };
        // Source.
        label(&appwin::tr("img_lock.dlg_source"), &r.source);
        let line = if ring(Slot::Source) || hot == Some(Slot::Source) { pal.accent } else { pal.btn_line };
        g.round(&r.source, theme::s(6), Some(pal.card), Some(line));
        let shown = choice.as_ref().map_or_else(|| appwin::tr("img_lock.dlg_choose"), |c| c.label.clone());
        let tr_ = RECT { left: r.source.left + theme::s(10), top: r.source.top + theme::s(6), right: r.source.right - theme::s(30), bottom: r.source.bottom - theme::s(4) };
        theme::text(dc, &shown, &tr_, f.lead, if choice.is_some() { pal.ink } else { pal.dim }, 0);
        theme::tips_if_cut(dc, &shown, &tr_, f.lead);
        let (cx, cy, d) = ((r.source.right - theme::s(16)) as f32, ((r.source.top + r.source.bottom) / 2) as f32, theme::s(4) as f32);
        g.polyline(&[(cx - d, cy - d / 2.0), (cx, cy + d / 2.0), (cx + d, cy - d / 2.0)], pal.dim, (theme::s(2) as f32).max(1.6));
        // Image file.
        label(&appwin::tr("img_lock.dlg_dest"), &r.dest);
        let edit_focus = unsafe { GetFocus() } == unsafe { GetDlgItem(hwnd, ID_DEST) };
        g.round(&r.dest, theme::s(6), Some(pal.card), Some(if edit_focus { pal.accent } else { pal.btn_line }));
        theme::button(
            dc, &g, &pal, &f, &r.browse, &appwin::tr("img_lock.browse"), theme::Kind::Secondary,
            theme::BtnState { hot: hot == Some(Slot::Browse), focus: ring(Slot::Browse), enabled: true },
        );
        // Switches.
        let row = |b: &RECT, on: bool, text: &str, slot: Slot| {
            let cy = (b.top + b.bottom) / 2;
            let wd = theme::switch(&g, &pal, b.left, cy, on, true);
            let tr_ = RECT { left: b.left + wd + theme::s(10), top: b.top, right: b.right, bottom: b.bottom };
            theme::text(dc, text, &tr_, f.lead, pal.ink, 0x4 /* DT_VCENTER */ | 0x20 /* DT_SINGLELINE */);
            if ring(slot) {
                g.round(&RECT { left: b.left - theme::s(3), top: b.top - theme::s(2), right: b.left + wd + theme::s(3), bottom: b.bottom + theme::s(2) }, theme::s(10), None, Some(pal.accent));
            }
        };
        row(&r.verify, verify, &appwin::tr("img_lock.dlg_verify"), Slot::Verify);
        row(&r.split, split, &appwin::tr("img_lock.dlg_split"), Slot::Split);
        let sedit_focus = unsafe { GetFocus() } == unsafe { GetDlgItem(hwnd, ID_SPLIT) };
        g.round(&r.split_box, theme::s(6), Some(if split { pal.card } else { pal.btn_off }), Some(if sedit_focus { pal.accent } else if split { pal.btn_line } else { pal.btn_off_line }));
        let mib = RECT { left: r.split_box.right + theme::s(8), top: r.split_box.top, right: rc.right - theme::s(16), bottom: r.split_box.bottom };
        theme::text(dc, &appwin::tr("img_lock.dlg_mib"), &mib, f.lead, if split { pal.ink } else { pal.dim }, 0x4 | 0x20);
        // What is wrong, and the buttons.
        if !error.is_empty() {
            let er = RECT { left: theme::s(16), top: theme::s(228), right: rc.right - theme::s(16), bottom: rc.bottom - theme::s(54) };
            theme::paragraph_cut(dc, &error, &er, f.small, RED);
        }
        theme::button(
            dc, &g, &pal, &f, &r.cancel, &appwin::tr("label.cancel"), theme::Kind::Secondary,
            theme::BtnState { hot: hot == Some(Slot::Cancel), focus: ring(Slot::Cancel), enabled: true },
        );
        theme::button(
            dc, &g, &pal, &f, &r.ok, &appwin::tr("img_lock.dlg_create"), theme::Kind::Primary,
            theme::BtnState { hot: hot == Some(Slot::Ok), focus: ring(Slot::Ok), enabled: true },
        );
    });
}

/// The painted control under a point.
fn slot_at(x: i32, y: i32) -> Option<Slot> {
    with(|s| {
        let r = &s.rects;
        [
            (Slot::Source, r.source),
            (Slot::Browse, r.browse),
            (Slot::Verify, r.verify),
            (Slot::Split, r.split),
            (Slot::Cancel, r.cancel),
            (Slot::Ok, r.ok),
        ]
        .into_iter()
        .find(|(_, b)| inside(b, x, y))
        .map(|(sl, _)| sl)
    })
    .flatten()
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
        WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
            let pal = Pal::get();
            // A box that is off shows its text dimmed.
            let off = with(|s| !s.split).unwrap_or(false) && lp as HWND == GetDlgItem(hwnd, ID_SPLIT);
            let (ink, bg) = if off { (pal.dim, pal.btn_off) } else { (pal.ink, pal.card) };
            SetTextColor(wp as HDC, theme::rgb(ink));
            SetBkColor(wp as HDC, theme::rgb(bg));
            theme::brush(bg) as LRESULT
        }
        WM_CLOSE => {
            with(|s| s.done = true);
            0
        }
        WM_COMMAND => {
            // EN_SETFOCUS / EN_KILLFOCUS: the outline of the box follows.
            if matches!((wp >> 16) & 0xffff, 0x100 | 0x200) {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            match wp & 0xffff {
                1 => accept(hwnd),
                2 => {
                    with(|s| s.done = true);
                }
                _ => {}
            }
            0
        }
        WM_LBUTTONDOWN => {
            theme::note_input(msg, wp);
            let (x, y) = xy(lp);
            if let Some(slot) = slot_at(x, y) {
                with(|s| s.focus = slot);
                SetFocus(hwnd);
                press(hwnd, slot);
            }
            0
        }
        WM_MOUSEMOVE => {
            let (x, y) = xy(lp);
            theme::tips_hover(hwnd, x, y);
            let h = slot_at(x, y);
            if with(|s| std::mem::replace(&mut s.hot, h) != h).unwrap_or(false) {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
