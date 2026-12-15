//! The look of the program in one place: the colors, the fonts and a few
//! anti-aliased shapes (rounded cards, pills, buttons). The numbers come
//! from the approved design (Segoe UI, 10 px cards, 6 px buttons, pills
//! with a tinted background). Shapes go through gdiplus.dll (found by name
//! at run time: no import, no DLL beside the exe) and text through plain
//! GDI so ClearType keeps working.
//!
//! In Windows high contrast mode every color comes from the system palette,
//! and a status stays readable because it is also a shape and a word, never
//! only a tint.
use crate::draw::Shape;
use core::ffi::c_void;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicI8, AtomicU8, AtomicUsize, Ordering::Relaxed};
use windows_sys::Win32::Foundation::{COLORREF, HWND, POINT, RECT, SIZE};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::UI::Controls::SetWindowTheme;
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::util::w;

// ---------------------------------------------------------------------------------------------------------------
// The palette of one paint, as 0xRRGGBB
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct Pal {
    pub hc: bool,
    pub bg: u32,
    pub card: u32,
    pub head: u32,
    pub head_line: u32,
    pub line: u32,
    pub div: u32,
    pub ink: u32,
    pub dim: u32,
    pub accent: u32,
    pub accent_tint: u32,
    pub sel: u32,
    pub btn_line: u32,
    pub rail_line: u32,
    pub primary_bg: u32,
    pub primary_fg: u32,
    pub primary_hot: u32,
    pub btn_hot: u32,
    pub btn_off: u32,
    pub btn_off_line: u32,
}

fn sys(i: i32) -> u32 {
    let c = unsafe { GetSysColor(i) };
    ((c & 0xff) << 16) | (c & 0xff00) | ((c >> 16) & 0xff)
}

/// HIGHCONTRASTW by hand (it lives in a feature of its own that nothing else
/// here needs).
#[repr(C)]
struct HighContrast {
    size: u32,
    flags: u32,
    scheme: *mut u16,
}

/// SPI_GETHIGHCONTRAST (0x0042) and HCF_HIGHCONTRASTON (1).
fn read_high_contrast() -> bool {
    let mut hc = HighContrast {
        size: size_of::<HighContrast>() as u32,
        flags: 0,
        scheme: null_mut(),
    };
    unsafe {
        SystemParametersInfoW(0x0042, hc.size, &mut hc as *mut _ as *mut c_void, 0) != 0
            && hc.flags & 1 != 0
    }
}

/// High contrast as last read: -1 not read yet, 0 off, 1 on. `Pal::get` runs
/// for every control and every paint, so the system call is made once and
/// again only when Windows reports a settings change (`refresh_contrast`).
static HC: AtomicI8 = AtomicI8::new(-1);

fn high_contrast() -> bool {
    match HC.load(Relaxed) {
        -1 => {
            let now = read_high_contrast();
            HC.store(now as i8, Relaxed);
            now
        }
        v => v == 1,
    }
}

/// Reads the high-contrast setting again. True when it changed.
pub fn refresh_contrast() -> bool {
    let now = read_high_contrast() as i8;
    HC.swap(now, Relaxed) != now
}

impl Pal {
    pub fn get() -> Pal {
        if high_contrast() {
            let (win, txt) = (sys(1 /* COLOR_WINDOW */), sys(8 /* COLOR_WINDOWTEXT */));
            return Pal {
                hc: true,
                bg: win,
                card: win,
                head: win,
                head_line: txt,
                line: txt,
                div: txt,
                ink: txt,
                dim: txt,
                accent: sys(26 /* COLOR_HOTLIGHT */),
                accent_tint: win,
                sel: sys(13 /* COLOR_HIGHLIGHT */),
                btn_line: txt,
                rail_line: txt,
                primary_bg: sys(13),
                primary_fg: sys(14 /* COLOR_HIGHLIGHTTEXT */),
                primary_hot: sys(13),
                btn_hot: win,
                btn_off: win,
                btn_off_line: txt,
            };
        }
        if dark() { Pal::night() } else { Pal::design() }
    }

    /// The colors of the approved design (Windows 11 light surfaces).
    pub fn design() -> Pal {
        Pal {
            hc: false,
            bg: 0xF3F3F3,
            card: 0xFFFFFF,
            head: 0xFAFAFA,
            head_line: 0xE6E6E6,
            line: 0xE0E0E0,
            div: 0xEFEFEF,
            ink: 0x1B1B1B,
            dim: 0x505050,
            accent: 0x005FB8,
            accent_tint: 0xE5F0FB,
            sel: 0xEAF3FC,
            btn_line: 0x8A8A8A,
            rail_line: 0xDADADA,
            primary_bg: 0x005FB8,
            primary_fg: 0xFFFFFF,
            primary_hot: 0x004E98,
            btn_hot: 0xF1F1F1,
            btn_off: 0xF3F3F3,
            btn_off_line: 0xD6D6D6,
        }
    }

    /// The same design in the dark variant (Windows 11 dark surfaces; the
    /// accent is the lighter blue of dark mode).
    pub fn night() -> Pal {
        Pal {
            hc: false,
            bg: 0x202020,
            card: 0x2B2B2B,
            head: 0x353535,
            head_line: 0x404040,
            line: 0x3A3A3A,
            div: 0x353535,
            ink: 0xF3F3F3,
            dim: 0xBDBDBD,
            accent: 0x60CDFF,
            accent_tint: 0x1D3347,
            sel: 0x383838,
            btn_line: 0x777777,
            rail_line: 0x333333,
            primary_bg: 0x60CDFF,
            primary_fg: 0x0A0A0A,
            primary_hot: 0x4DB5E8,
            btn_hot: 0x383838,
            btn_off: 0x262626,
            btn_off_line: 0x4A4A4A,
        }
    }

    /// Background and text color of a status pill.
    pub fn tone(&self, sh: Shape) -> (u32, u32) {
        if self.hc {
            return (self.card, self.ink);
        }
        if dark() {
            return match sh {
                Shape::Ok => (0x17382A, 0x7EE0A3),
                Shape::Warn => (0x40331A, 0xF5C26B),
                Shape::Err => (0x4A2326, 0xFF9DA2),
                Shape::Locked => (0x1D3347, 0x60CDFF),
                Shape::Busy | Shape::Info => (0x3A3A3A, 0xE2E2E2),
            };
        }
        match sh {
            Shape::Ok => (0xE3F4EA, 0x0F6B3A),
            Shape::Warn => (0xFFF1D6, 0x7A4B00),
            Shape::Err => (0xFDE7E9, 0xA4262C),
            Shape::Locked => (0xE5F0FB, 0x005FB8),
            Shape::Busy | Shape::Info => (0xE8E8E8, 0x2B2B2B),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Light, dark, or follow Windows
// ---------------------------------------------------------------------------------------------------------------

/// 0 follows the Windows app mode, 1 light, 2 dark.
static MODE: AtomicU8 = AtomicU8::new(0);
/// What the choice resolves to now; read at every paint, so it is one
/// atomic load.
static DARK: AtomicBool = AtomicBool::new(false);

pub fn mode() -> u8 {
    MODE.load(Relaxed)
}

/// Sets the choice and resolves it. True when the colors changed.
pub fn set_mode(m: u8) -> bool {
    MODE.store(m.min(2), Relaxed);
    refresh_dark()
}

/// Resolves the choice again (Windows may have changed its own mode). True
/// when the result changed.
pub fn refresh_dark() -> bool {
    let now = match mode() {
        1 => false,
        2 => true,
        _ => system_dark(),
    };
    DARK.swap(now, Relaxed) != now
}

pub fn dark() -> bool {
    DARK.load(Relaxed)
}

/// HKCU\...\Themes\Personalize\AppsUseLightTheme = 0 means apps are dark.
/// Missing = light.
fn system_dark() -> bool {
    let mut v = 1u32;
    let mut n = 4u32;
    let key = w("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");
    let val = w("AppsUseLightTheme");
    let r = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            val.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut v as *mut u32).cast(),
            &mut n,
        )
    };
    r == 0 && v == 0
}

// ---------------------------------------------------------------------------------------------------------------
// DPI scale: every size below is in 96-dpi design pixels
// ---------------------------------------------------------------------------------------------------------------

/// The main window handle (set at creation): the DPI it lives on decides the
/// scale of every design pixel.
static MAIN_HWND: AtomicUsize = AtomicUsize::new(0);

pub fn set_main(hwnd: HWND) {
    MAIN_HWND.store(hwnd as usize, Relaxed);
}

/// The DPI of the monitor the main window is on (96 when unknown).
pub fn dpi() -> i32 {
    let h = MAIN_HWND.load(Relaxed);
    if h != 0 {
        let dpi = unsafe { GetDpiForWindow(h as HWND) };
        return if dpi == 0 { 96 } else { dpi as i32 };
    }
    // No window yet: the system DPI.
    unsafe {
        let dc = GetDC(null_mut());
        let dpi = GetDeviceCaps(dc, 88 /* LOGPIXELSY */);
        ReleaseDC(null_mut(), dc);
        if dpi == 0 { 96 } else { dpi }
    }
}

/// Scales one 96-dpi design pixel to the window's DPI.
pub fn s(v: i32) -> i32 {
    v * dpi() / 96
}

// ---------------------------------------------------------------------------------------------------------------
// Brushes, backgrounds, control colors
// ---------------------------------------------------------------------------------------------------------------

thread_local! {
    static BRUSHES: core::cell::RefCell<Vec<(u32, isize)>> =
        const { core::cell::RefCell::new(Vec::new()) };
}

/// A solid brush that lives as long as the program (a handful of colors at
/// most: two modes, a few surfaces).
pub fn brush(c: u32) -> HBRUSH {
    BRUSHES.with(|b| {
        let mut b = b.borrow_mut();
        if let Some(&(_, h)) = b.iter().find(|(k, _)| *k == c) {
            return h as HBRUSH;
        }
        let h = unsafe { CreateSolidBrush(rgb(c)) };
        b.push((c, h as isize));
        h
    })
}

/// WM_ERASEBKGND of a window of this program: the page color.
pub fn erase(hwnd: HWND, wp: usize) -> isize {
    let mut rc = RECT::default();
    unsafe { GetClientRect(hwnd, &mut rc) };
    fill(wp as HDC, &rc, Pal::get().bg);
    1
}

/// The page of a small window: the grey page with one white rounded card
/// over it, as the main window and the properties window are painted.
pub fn page(dc: HDC, g: &Gfx, rc: &RECT, pal: &Pal) {
    fill(dc, rc, pal.bg);
    let card = RECT {
        left: rc.left + s(8),
        top: rc.top + s(8),
        right: rc.right - s(8),
        bottom: rc.bottom - s(8),
    };
    g.round(&card, s(8), Some(pal.card), Some(pal.line));
}

/// Fills `r` with `c`.
pub fn fill(dc: HDC, r: &RECT, c: u32) {
    unsafe {
        // The cached brush while the cache is small (the surfaces of the two
        // modes); a one-off color is made and freed.
        let cached = BRUSHES.with(|b| b.borrow().len() < 48);
        if cached {
            FillRect(dc, r, brush(c));
        } else {
            let b = CreateSolidBrush(rgb(c));
            FillRect(dc, r, b);
            DeleteObject(b);
        }
    }
}

pub fn rgb(c: u32) -> COLORREF {
    ((c & 0xff) << 16) | (c & 0xff00) | (c >> 16)
}

// ---------------------------------------------------------------------------------------------------------------
// Fonts
// ---------------------------------------------------------------------------------------------------------------

pub fn make_font(px: i32, weight: i32, face: &str) -> HFONT {
    let mut lf: LOGFONTW = unsafe { core::mem::zeroed() };
    lf.lfHeight = -px;
    lf.lfWeight = weight;
    lf.lfCharSet = 1; // DEFAULT_CHARSET
    lf.lfQuality = 5; // CLEARTYPE_QUALITY
    for (i, c) in face.encode_utf16().take(31).enumerate() {
        lf.lfFaceName[i] = c;
    }
    unsafe { CreateFontIndirectW(&lf) }
}

/// The fonts of one paint (sizes in design pixels, scaled to the DPI).
/// Dropped with the value.
pub struct Fonts {
    pub title: HFONT,
    pub hero: HFONT,
    pub h2: HFONT,
    pub name: HFONT,
    pub lead: HFONT,
    pub body: HFONT,
    pub small: HFONT,
    pub mono: HFONT,
    pub semi: HFONT,
    pub bold: HFONT,
    pub icon: HFONT,
    /// The small icon font of the source row (15 px).
    pub icon_s: HFONT,
    /// The icon font of the grid view (32 px).
    pub icon_l: HFONT,
}

impl Fonts {
    pub fn new() -> Fonts {
        let f = |px: i32, wt: i32| make_font(s(px), wt, "Segoe UI");
        Fonts {
            title: f(26, 600),
            hero: f(22, 600),
            h2: f(16, 600),
            name: f(14, 600),
            lead: f(14, 400),
            body: f(13, 400),
            small: f(12, 400),
            mono: make_font(s(12), 400, "Consolas"),
            semi: f(13, 600),
            bold: f(14, 700),
            icon: make_font(s(22), 400, "Segoe MDL2 Assets"),
            icon_s: make_font(s(15), 400, "Segoe MDL2 Assets"),
            icon_l: make_font(s(30), 400, "Segoe MDL2 Assets"),
        }
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        for f in [
            self.title,
            self.hero,
            self.h2,
            self.name,
            self.lead,
            self.body,
            self.small,
            self.mono,
            self.semi,
            self.bold,
            self.icon,
            self.icon_s,
            self.icon_l,
        ] {
            unsafe { DeleteObject(f) };
        }
    }
}

thread_local! {
    static CACHE: core::cell::RefCell<Option<std::rc::Rc<Fonts>>> =
        const { core::cell::RefCell::new(None) };
}

/// The fonts kept between calls, shared.
pub fn shared() -> std::rc::Rc<Fonts> {
    CACHE.with(|c| {
        c.borrow_mut()
            .get_or_insert_with(|| std::rc::Rc::new(Fonts::new()))
            .clone()
    })
}

/// Runs `f` with fonts kept between calls (the cells of a list are drawn by
/// the hundreds).
pub fn cached<R>(f: impl FnOnce(&Fonts) -> R) -> R {
    let fonts = shared();
    f(&fonts)
}

/// Drops the cached fonts (the DPI changed).
pub fn reset_fonts() {
    CACHE.with(|c| *c.borrow_mut() = None);
}

/// A 3 px accent bar down the left edge that follows the rounded corners of
/// `r`: the same rounded rectangle in the accent color, clipped to its left
/// edge. Draw the selection's fill first.
pub fn edge_bar(dc: HDC, pal: &Pal, r: &RECT, radius: i32) {
    unsafe {
        let save = SaveDC(dc);
        IntersectClipRect(dc, r.left, r.top, r.left + s(3), r.bottom);
        Gfx::new(dc).round(r, radius, Some(pal.accent), None);
        RestoreDC(dc, save);
    }
}

/// The title strip of a card: its top `bottom - r.top` pixels in the strip
/// tint, with the card's outline and a line below. Draw the card first.
pub fn head_strip(dc: HDC, pal: &Pal, r: &RECT, radius: i32, bottom: i32) {
    unsafe {
        let save = SaveDC(dc);
        IntersectClipRect(dc, r.left, r.top, r.right, bottom);
        Gfx::new(dc).round(r, radius, Some(pal.head), Some(pal.line));
        RestoreDC(dc, save);
    }
    fill(
        dc,
        &RECT {
            left: r.left + 1,
            top: bottom,
            right: r.right - 1,
            bottom: bottom + 1,
        },
        pal.head_line,
    );
}

/// Draws one line of text (ellipsis when it does not fit) in `font` and
/// `color`. `flags` carries the horizontal anchor (DT_LEFT/DT_CENTER/
/// DT_RIGHT).
pub fn text(dc: HDC, t: &str, r: &RECT, font: HFONT, color: u32, flags: u32) {
    text_cut(
        dc,
        t,
        r,
        font,
        color,
        flags | 0x8000, /* DT_END_ELLIPSIS */
    );
}

/// One line of an identifier (a path, a program name): when it does not fit,
/// the "..." goes in the middle and the end, the file name, stays visible.
pub fn text_path(dc: HDC, t: &str, r: &RECT, font: HFONT, color: u32) {
    text_cut(dc, t, r, font, color, 0x4000 /* DT_PATH_ELLIPSIS */);
}

/// Text in a box too short for it: wrapped, with "..." at the end of the
/// last line that fits. The whole text goes to the tooltip.
pub fn paragraph_cut(dc: HDC, t: &str, r: &RECT, font: HFONT, color: u32) {
    if t.is_empty() {
        return;
    }
    let v: Vec<u16> = t.encode_utf16().collect();
    let mut rr = *r;
    unsafe {
        SelectObject(dc, font);
        SetTextColor(dc, rgb(color));
        SetBkMode(dc, 1 /* TRANSPARENT */);
        DrawTextW(
            dc,
            v.as_ptr(),
            v.len() as i32,
            &mut rr,
            0x10 | 0x800 | 0x8000 | 0x2000,
            // DT_WORDBREAK | DT_NOPREFIX | DT_END_ELLIPSIS | DT_EDITCONTROL
        );
    }
    // Only a text that did not fit gets a tip.
    if measure(dc, t, font, Some(r.right - r.left)).1 > r.bottom - r.top {
        tips_note(r, t);
    }
}

/// A text that a child control draws by itself: when it does not fit in `r`
/// at `font`, the window that is painting learns its whole text for the
/// tooltip (the cut itself is drawn by the control).
pub fn tips_if_cut(dc: HDC, t: &str, r: &RECT, font: HFONT) {
    if t.is_empty() {
        return;
    }
    let v: Vec<u16> = t.encode_utf16().collect();
    let mut size = SIZE { cx: 0, cy: 0 };
    unsafe {
        SelectObject(dc, font);
        if GetTextExtentPoint32W(dc, v.as_ptr(), v.len() as i32, &mut size) != 0
            && size.cx > r.right - r.left
        {
            tips_note(r, t);
        }
    }
}

/// Writes down that `t` is drawn cut at `r` (the paint in progress, see
/// `tips_begin`).
pub fn tips_note(r: &RECT, t: &str) {
    TIPS_NOW.with(|c| {
        if let Some(list) = c.borrow_mut().as_mut() {
            list.push((*r, t.to_string()));
        }
    });
}

fn text_cut(dc: HDC, t: &str, r: &RECT, font: HFONT, color: u32, flags: u32) {
    if t.is_empty() {
        return; // nothing to draw
    }
    let v: Vec<u16> = t.encode_utf16().collect();
    let mut rr = *r;
    unsafe {
        SelectObject(dc, font);
        SetTextColor(dc, rgb(color));
        SetBkMode(dc, 1 /* TRANSPARENT */);
        // A window that collects the cut texts (tips_begin) learns here which
        // ones did not fit.
        if TIPS_NOW.with(|c| c.borrow().is_some()) && rr.right - rr.left >= s(10) {
            let mut size = SIZE { cx: 0, cy: 0 };
            let wide = GetTextExtentPoint32W(dc, v.as_ptr(), v.len() as i32, &mut size) != 0
                && size.cx > rr.right - rr.left;
            if wide {
                TIPS_NOW.with(|c| {
                    if let Some(list) = c.borrow_mut().as_mut() {
                        list.push((rr, t.to_string()));
                    }
                });
            }
        }
        DrawTextW(
            dc,
            v.as_ptr(),
            v.len() as i32,
            &mut rr,
            flags | 0x20 | 0x4 | 0x800,
        );
        // DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Tooltips for the texts that were cut ("...") in the windows this program
// paints itself
// ---------------------------------------------------------------------------------------------------------------

thread_local! {
    /// The cut texts of the paint in progress: (where it was drawn, the whole
    /// text).
    static TIPS_NOW: core::cell::RefCell<Option<Vec<(RECT, String)>>> =
        const { core::cell::RefCell::new(None) };
    /// The cut texts of the last paint of each window.
    static TIPS_MAP: core::cell::RefCell<std::collections::HashMap<isize, Vec<(RECT, String)>>> =
        core::cell::RefCell::new(std::collections::HashMap::new());
    static TIP_WIN: core::cell::Cell<isize> = const { core::cell::Cell::new(0) };
    static TIP_SHOWN: core::cell::RefCell<String> = const { core::cell::RefCell::new(String::new()) };
    /// The window whose cut text is shown (0: a text asked for by name).
    static TIP_ORIGIN: core::cell::Cell<isize> = const { core::cell::Cell::new(0) };
    /// Where the tip window is now (x, y, width, height); all zero while hidden.
    static TIP_AT: core::cell::Cell<(i32, i32, i32, i32)> = const { core::cell::Cell::new((0, 0, 0, 0)) };
}

/// Start of a paint: from here the texts that do not fit are written down.
pub fn tips_begin() {
    TIPS_NOW.with(|c| *c.borrow_mut() = Some(Vec::new()));
}

/// End of the paint of `hwnd`: its cut texts are kept for the mouse.
pub fn tips_end(hwnd: HWND) {
    let list = TIPS_NOW.with(|c| c.borrow_mut().take()).unwrap_or_default();
    TIPS_MAP.with(|m| {
        let mut m = m.borrow_mut();
        // The windows that are gone leave nothing behind.
        if m.len() > 8 {
            m.retain(|h, _| unsafe { IsWindow(*h as HWND) != 0 });
        }
        m.insert(hwnd as isize, list);
    });
    // The content may have scrolled under a resting pointer.
    if TIP_ORIGIN.with(core::cell::Cell::get) == hwnd as isize
        && !TIP_SHOWN.with(|c| c.borrow().is_empty())
    {
        let mut p = POINT { x: 0, y: 0 };
        unsafe {
            GetCursorPos(&mut p);
            ScreenToClient(hwnd, &mut p);
        }
        tips_hover(hwnd, p.x, p.y);
    }
}

/// Rows scrolled under a fixed header (above `y`) are not there for the mouse.
pub fn tips_drop_above(y: i32) {
    TIPS_NOW.with(|c| {
        if let Some(list) = c.borrow_mut().as_mut() {
            list.retain(|(r, _)| r.top >= y);
        }
    });
}

/// The mouse is at (x, y) of the painted area of `hwnd`: shows the whole
/// text if it is over a cut one, else hides.
pub fn tips_hover(hwnd: HWND, x: i32, y: i32) {
    let text = TIPS_MAP.with(|m| {
        m.borrow().get(&(hwnd as isize)).and_then(|l| {
            l.iter()
                .rev()
                .find(|(r, _)| x >= r.left && x < r.right && y >= r.top && y < r.bottom)
                .map(|(_, t)| t.clone())
        })
    });
    match text {
        Some(t) => tip_show(&t, hwnd),
        None => tips_hide(),
    }
}

const TIP_CLASS: &str = "RawFSManagerTip";

/// The floating tip: a small window of our own, in the colors of the theme,
/// that never takes the focus or the mouse.
fn tip_window() -> HWND {
    let cur = TIP_WIN.with(core::cell::Cell::get);
    if cur != 0 {
        return cur as HWND;
    }
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = w(TIP_CLASS);
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(tip_proc),
            hInstance: hinst,
            lpszClassName: cls.as_ptr(),
            ..Default::default()
        };
        RegisterClassExW(&wc);
        // NOACTIVATE | TOOLWINDOW | TOPMOST | TRANSPARENT; WS_POPUP.
        let tip = CreateWindowExW(
            0x0800_0000 | 0x80 | 0x8 | 0x20,
            cls.as_ptr(),
            std::ptr::null(),
            0x8000_0000,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinst,
            null_mut(),
        );
        TIP_WIN.with(|c| c.set(tip as isize));
        tip
    }
}

unsafe extern "system" fn tip_proc(hwnd: HWND, msg: u32, wp: usize, lp: isize) -> isize {
    match msg {
        WM_ERASEBKGND => 1,
        WM_NCHITTEST => -1, // HTTRANSPARENT
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = core::mem::zeroed();
            let dc = BeginPaint(hwnd, &mut ps);
            let mut rc = RECT::default();
            GetClientRect(hwnd, &mut rc);
            let pal = Pal::get();
            fill(dc, &rc, pal.btn_line);
            let inner = RECT {
                left: 1,
                top: 1,
                right: rc.right - 1,
                bottom: rc.bottom - 1,
            };
            fill(dc, &inner, pal.card);
            let text = TIP_SHOWN.with(|c| c.borrow().clone());
            let tr = RECT {
                left: s(9),
                top: s(6),
                right: rc.right - s(9),
                bottom: rc.bottom - s(6),
            };
            paragraph(dc, &text, &tr, shared().body, pal.ink);
            EndPaint(hwnd, &ps);
            0
        }
        WM_TIMER => {
            // Gone once the pointer leaves the window it belongs to, or a
            // button goes down.
            let down = (GetAsyncKeyState(0x01) | GetAsyncKeyState(0x02)) < 0;
            let origin = TIP_ORIGIN.with(core::cell::Cell::get);
            let mut p = POINT { x: 0, y: 0 };
            GetCursorPos(&mut p);
            // A control of that window (the shortcut button, say) counts as
            // the window: the tip must not go away and come back under it.
            let under = WindowFromPoint(p);
            let outside =
                origin != 0 && under as isize != origin && IsChild(origin as HWND, under) == 0;
            if down || outside {
                tips_hide();
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

/// Shows `text` at the pointer, moved only as far as needed to stay whole
/// inside the work area of that screen. Called again, it follows the pointer.
fn tip_show(text: &str, origin: HWND) {
    TIP_ORIGIN.with(|c| c.set(origin as isize));
    let changed = TIP_SHOWN.with(|c| *c.borrow() != text);
    if changed {
        TIP_SHOWN.with(|c| *c.borrow_mut() = text.to_string());
    }
    let tip = tip_window();
    unsafe {
        let mut p = POINT { x: 0, y: 0 };
        GetCursorPos(&mut p);
        let mut mi: MONITORINFO = core::mem::zeroed();
        mi.cbSize = size_of::<MONITORINFO>() as u32;
        let mon = MonitorFromPoint(p, 1 /* MONITOR_DEFAULTTONEAREST */);
        if GetMonitorInfoW(mon, &mut mi) == 0 {
            return;
        }
        let a = mi.rcWork;
        let max_w = s(520).min((a.right - a.left - s(16)).max(s(120)));
        let dc = GetDC(tip);
        let (tw, th) = measure(dc, text, shared().body, Some(max_w - s(18)));
        ReleaseDC(tip, dc);
        let (wd, ht) = (tw + s(20), (th + s(12)).min(a.bottom - a.top));
        let x = (p.x + s(12)).min(a.right - wd).max(a.left);
        // No room below: above the pointer, so the tip never covers it.
        let mut y = p.y + s(20);
        if y + ht > a.bottom {
            y = p.y - ht - s(8);
        }
        let y = y.min(a.bottom - ht).max(a.top);
        // Moving the window under a resting pointer makes Windows send a new
        // mouse move, which would move it again: it flickers. So it is only
        // touched when its place or its text really changed.
        if !changed && TIP_AT.with(core::cell::Cell::get) == (x, y, wd, ht) {
            return;
        }
        TIP_AT.with(|c| c.set((x, y, wd, ht)));
        // HWND_TOPMOST; SWP_NOACTIVATE | SWP_SHOWWINDOW.
        SetWindowPos(tip, (-1isize) as HWND, x, y, wd, ht, 0x10 | 0x40);
        if changed {
            InvalidateRect(tip, std::ptr::null(), 0);
        }
        SetTimer(tip, 1, 120, None);
    }
}

/// A tooltip with this text at the pointer (for a control the program does
/// not paint).
pub fn tip_text(t: &str) {
    tip_show(t, null_mut());
}

pub fn tips_hide() {
    if TIP_SHOWN.with(|c| c.borrow().is_empty()) {
        return;
    }
    TIP_SHOWN.with(|c| c.borrow_mut().clear());
    TIP_AT.with(|c| c.set((0, 0, 0, 0)));
    let cur = TIP_WIN.with(core::cell::Cell::get);
    if cur != 0 {
        unsafe {
            KillTimer(cur as HWND, 1);
            ShowWindow(cur as HWND, 0 /* SW_HIDE */);
        }
    }
}

/// Draws wrapped text from the top of `r`.
pub fn paragraph(dc: HDC, t: &str, r: &RECT, font: HFONT, color: u32) {
    if t.is_empty() {
        return;
    }
    let t = &hard_wrap(dc, font, t, r.right - r.left);
    let v: Vec<u16> = t.encode_utf16().collect();
    let mut rr = *r;
    unsafe {
        SelectObject(dc, font);
        SetTextColor(dc, rgb(color));
        SetBkMode(dc, 1);
        DrawTextW(dc, v.as_ptr(), v.len() as i32, &mut rr, 0x10 | 0x800); // DT_WORDBREAK | DT_NOPREFIX
    }
}

/// Breaks every line of `t` at `width`, at a space when there is one: for a
/// view that draws line by line.
pub fn wrap_lines(dc: HDC, font: HFONT, t: &str, width: i32) -> String {
    let width = width.max(s(20));
    unsafe { SelectObject(dc, font) };
    let mut out: Vec<String> = Vec::new();
    for line in t.lines() {
        let units: Vec<u16> = line.replace('\t', "    ").encode_utf16().collect();
        let mut rest = units.as_slice();
        loop {
            let mut fit = 0;
            let mut size = SIZE { cx: 0, cy: 0 };
            unsafe {
                GetTextExtentExPointW(
                    dc,
                    rest.as_ptr(),
                    rest.len().min(2000) as i32,
                    width,
                    &mut fit,
                    null_mut(),
                    &mut size,
                );
            }
            let mut n = (fit.max(1) as usize).min(rest.len());
            if n < rest.len() {
                if let Some(i) = rest[..n].iter().rposition(|&c| c == 32).filter(|&i| i > 0) {
                    n = i + 1;
                } else if (0xD800..0xDC00).contains(&rest[n - 1]) {
                    // Never between the halves of a surrogate pair.
                    n = if n > 1 { n - 1 } else { 2 };
                }
            }
            out.push(String::from_utf16_lossy(&rest[..n]));
            rest = &rest[n..];
            if rest.is_empty() {
                break;
            }
        }
    }
    out.join("\n")
}

/// DrawText wraps between words only: a word wider than the box (a long
/// path) is broken here, by characters, at the width of the box.
fn hard_wrap<'a>(dc: HDC, font: HFONT, t: &'a str, width: i32) -> std::borrow::Cow<'a, str> {
    let width = width.max(s(20));
    let longest = t
        .split(char::is_whitespace)
        .map(|wd| wd.chars().count())
        .max()
        .unwrap_or(0) as i32;
    if longest * s(14) <= width {
        return std::borrow::Cow::Borrowed(t);
    }
    unsafe { SelectObject(dc, font) };
    let mut out = String::with_capacity(t.len() + 8);
    let mut first = true;
    for line in t.split('\n') {
        if !first {
            out.push('\n');
        }
        first = false;
        for word in line.split_inclusive(char::is_whitespace) {
            let bare = word.trim_end_matches(char::is_whitespace);
            let units: Vec<u16> = bare.encode_utf16().collect();
            let mut size = SIZE { cx: 0, cy: 0 };
            let wide = unsafe {
                GetTextExtentPoint32W(dc, units.as_ptr(), units.len() as i32, &mut size) != 0
            } && size.cx > width;
            if !wide {
                out.push_str(word);
                continue;
            }
            let chars: Vec<char> = bare.chars().collect();
            let mut from = 0;
            while from < chars.len() {
                let mut to = from + 1;
                while to < chars.len() {
                    let piece: Vec<u16> = chars[from..=to]
                        .iter()
                        .collect::<String>()
                        .encode_utf16()
                        .collect();
                    let mut sz = SIZE { cx: 0, cy: 0 };
                    let fits = unsafe {
                        GetTextExtentPoint32W(dc, piece.as_ptr(), piece.len() as i32, &mut sz) != 0
                    } && sz.cx <= width;
                    if !fits {
                        break;
                    }
                    to += 1;
                }
                out.extend(chars[from..to].iter());
                from = to;
                if from < chars.len() {
                    out.push('\n');
                }
            }
            out.push_str(&word[bare.len()..]);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Size of the text in `font`; wrapped at `wrap` pixels when given.
pub fn measure(dc: HDC, t: &str, font: HFONT, wrap: Option<i32>) -> (i32, i32) {
    if t.is_empty() {
        return (0, 0);
    }
    let t = &match wrap {
        Some(wd) => hard_wrap(dc, font, t, wd),
        None => std::borrow::Cow::Borrowed(t),
    };
    let v: Vec<u16> = t.encode_utf16().collect();
    let mut r = RECT {
        left: 0,
        top: 0,
        right: wrap.unwrap_or(0).max(1),
        bottom: 0,
    };
    let flags = if wrap.is_some() {
        0x400 | 0x10 | 0x800 // DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX
    } else {
        0x400 | 0x20 | 0x800 // DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX
    };
    unsafe {
        SelectObject(dc, font);
        DrawTextW(dc, v.as_ptr(), v.len() as i32, &mut r, flags);
    }
    (r.right - r.left, r.bottom - r.top)
}

// ---------------------------------------------------------------------------------------------------------------
// Shapes (GDI+ found by name: the exe has no import for it)
// ---------------------------------------------------------------------------------------------------------------

/// The GDI+ entry points this file uses, found by name when the first shape
/// is drawn. When the DLL cannot be loaded the shapes fall back to plain GDI
/// instead of failing.
struct Api {
    from_hdc: unsafe extern "system" fn(HDC, *mut *mut c_void) -> i32,
    delete_graphics: unsafe extern "system" fn(*mut c_void) -> i32,
    smoothing: unsafe extern "system" fn(*mut c_void, i32) -> i32,
    pixel_offset: unsafe extern "system" fn(*mut c_void, i32) -> i32,
    solid_fill: unsafe extern "system" fn(u32, *mut *mut c_void) -> i32,
    delete_brush: unsafe extern "system" fn(*mut c_void) -> i32,
    fill_path: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> i32,
    fill_ellipse: unsafe extern "system" fn(*mut c_void, *mut c_void, f32, f32, f32, f32) -> i32,
    pen: unsafe extern "system" fn(u32, f32, i32, *mut *mut c_void) -> i32,
    pen_join: unsafe extern "system" fn(*mut c_void, i32) -> i32,
    pen_start_cap: unsafe extern "system" fn(*mut c_void, i32) -> i32,
    pen_end_cap: unsafe extern "system" fn(*mut c_void, i32) -> i32,
    draw_path: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> i32,
    delete_pen: unsafe extern "system" fn(*mut c_void) -> i32,
    path: unsafe extern "system" fn(i32, *mut *mut c_void) -> i32,
    delete_path: unsafe extern "system" fn(*mut c_void) -> i32,
    arc: unsafe extern "system" fn(*mut c_void, f32, f32, f32, f32, f32, f32) -> i32,
    line: unsafe extern "system" fn(*mut c_void, f32, f32, f32, f32) -> i32,
    close: unsafe extern "system" fn(*mut c_void) -> i32,
    flush: unsafe extern "system" fn(*mut c_void, i32) -> i32,
    shutdown: unsafe extern "system" fn(usize),
    token: usize,
}

/// The loaded entry points (leaked box), or null before the first use.
static API: AtomicUsize = AtomicUsize::new(0);
/// gdiplus.dll could not be loaded: drawing falls back to plain GDI and it
/// is not tried again.
static API_FAILED: AtomicBool = AtomicBool::new(false);

fn load_api() -> Option<Api> {
    unsafe {
        let name = w("gdiplus.dll");
        let lib = LoadLibraryW(name.as_ptr());
        if lib.is_null() {
            return None;
        }
        let sym = |name: &str| -> Option<unsafe extern "system" fn() -> isize> {
            let mut n = name.as_bytes().to_vec();
            n.push(0);
            GetProcAddress(lib, n.as_ptr())
        };
        type Startup = unsafe extern "system" fn(*mut usize, *const c_void, *mut c_void) -> i32;
        let start: Startup = core::mem::transmute(sym("GdiplusStartup")?);
        let shutdown: unsafe extern "system" fn(usize) =
            core::mem::transmute(sym("GdiplusShutdown")?);
        // GdiplusStartupInput { version 1, the rest null }.
        let input: [usize; 4] = [1, 0, 0, 0];
        let mut token = 0usize;
        if start(&mut token, input.as_ptr().cast(), null_mut()) != 0 {
            // The DLL stays loaded for the life of the process (the reference keeps it too).
            return None;
        }
        macro_rules! f {
            ($n:literal) => {
                core::mem::transmute(sym($n)?)
            };
        }
        // A symbol that is missing after the start must not leave GDI+
        // started: undo the start and the load.
        let api = (|| {
            Some(Api {
                from_hdc: f!("GdipCreateFromHDC"),
                delete_graphics: f!("GdipDeleteGraphics"),
                smoothing: f!("GdipSetSmoothingMode"),
                pixel_offset: f!("GdipSetPixelOffsetMode"),
                solid_fill: f!("GdipCreateSolidFill"),
                delete_brush: f!("GdipDeleteBrush"),
                fill_path: f!("GdipFillPath"),
                fill_ellipse: f!("GdipFillEllipse"),
                pen: f!("GdipCreatePen1"),
                pen_join: f!("GdipSetPenLineJoin"),
                pen_start_cap: f!("GdipSetPenStartCap"),
                pen_end_cap: f!("GdipSetPenEndCap"),
                draw_path: f!("GdipDrawPath"),
                delete_pen: f!("GdipDeletePen"),
                path: f!("GdipCreatePath"),
                delete_path: f!("GdipDeletePath"),
                arc: f!("GdipAddPathArc"),
                line: f!("GdipAddPathLine"),
                close: f!("GdipClosePathFigure"),
                flush: f!("GdipFlush"),
                shutdown,
                token,
            })
        })();
        if api.is_none() {
            shutdown(token);
            // The DLL stays loaded for the life of the process (the reference keeps it too).
        }
        api
    }
}
fn api() -> Option<&'static Api> {
    let p = API.load(Relaxed);
    if p != 0 {
        return Some(unsafe { &*(p as *const Api) });
    }
    if API_FAILED.load(Relaxed) {
        return None;
    }
    match load_api() {
        Some(a) => {
            let p = Box::into_raw(Box::new(a));
            match API.compare_exchange(0, p as usize, Relaxed, Relaxed) {
                Ok(_) => Some(unsafe { &*p }),
                Err(first) => {
                    unsafe {
                        let dup = Box::from_raw(p);
                        (dup.shutdown)(dup.token);
                        // (no FreeLibrary: the DLL stays for the life of the process)
                        Some(&*(first as *const Api))
                    }
                }
            }
        }
        None => {
            API_FAILED.store(true, Relaxed);
            None
        }
    }
}

fn argb(c: u32) -> u32 {
    0xFF00_0000 | c
}

/// A drawing surface on a device context. Every shape is flushed at once, so
/// the GDI text drawn between two shapes lands in the right order.
pub struct Gfx {
    dc: HDC,
    g: *mut c_void,
}

impl Gfx {
    pub fn new(dc: HDC) -> Gfx {
        let mut g: *mut c_void = null_mut();
        if let Some(a) = api() {
            unsafe {
                (a.from_hdc)(dc, &mut g);
                (a.smoothing)(g, 2 /* SmoothingModeAntiAlias */);
                (a.pixel_offset)(g, 2 /* PixelOffsetModeHalf */);
            }
        }
        Gfx { dc, g }
    }

    fn gp(&self) -> Option<&'static Api> {
        if self.g.is_null() { None } else { api() }
    }

    fn fill_path(&self, a: &Api, p: *mut c_void, color: u32) {
        unsafe {
            let mut b: *mut c_void = null_mut();
            (a.solid_fill)(argb(color), &mut b);
            (a.fill_path)(self.g, b, p);
            (a.delete_brush)(b);
        }
    }

    fn stroke_path(&self, a: &Api, p: *mut c_void, c: u32, width: f32, round_caps: bool) {
        unsafe {
            let mut pen: *mut c_void = null_mut();
            (a.pen)(argb(c), width, 3 /* UnitPixel */, &mut pen);
            (a.pen_join)(pen, 2 /* LineJoinRound */);
            if round_caps {
                (a.pen_start_cap)(pen, 2 /* LineCapRound */);
                (a.pen_end_cap)(pen, 2);
            }
            (a.draw_path)(self.g, pen, p);
            (a.delete_pen)(pen);
        }
    }

    fn flush(&self, a: &Api) {
        unsafe {
            (a.flush)(self.g, 0 /* FlushIntentionSync */)
        };
    }

    /// A path of a rounded rectangle (radius in pixels, clamped to half the
    /// short side).
    fn rr_path(a: &Api, x: f32, y: f32, w: f32, h: f32, r: f32) -> *mut c_void {
        let r = r.min(w / 2.0).min(h / 2.0).max(0.0);
        let d = r * 2.0;
        let mut p: *mut c_void = null_mut();
        unsafe {
            (a.path)(0 /* FillModeAlternate */, &mut p);
            if d < 0.5 {
                (a.line)(p, x, y, x + w, y);
                (a.line)(p, x + w, y, x + w, y + h);
                (a.line)(p, x + w, y + h, x, y + h);
            } else {
                (a.arc)(p, x, y, d, d, 180.0, 90.0);
                (a.arc)(p, x + w - d, y, d, d, 270.0, 90.0);
                (a.arc)(p, x + w - d, y + h - d, d, d, 0.0, 90.0);
                (a.arc)(p, x, y + h - d, d, d, 90.0, 90.0);
            }
            (a.close)(p);
        }
        p
    }

    /// A rounded rectangle: filled, outlined with 1 px (inside the
    /// rectangle) or both.
    pub fn round(&self, r: &RECT, radius: i32, fill: Option<u32>, line: Option<u32>) {
        let Some(a) = self.gp() else {
            // No GDI+: the same shape with GDI.
            unsafe {
                let pen = CreatePen(
                    if line.is_some() {
                        0 /* PS_SOLID */
                    } else {
                        5 /* PS_NULL */
                    },
                    1,
                    rgb(line.unwrap_or(0)),
                );
                let brush = fill.map(|c| CreateSolidBrush(rgb(c)));
                let (op, ob) = (
                    SelectObject(self.dc, pen),
                    SelectObject(
                        self.dc,
                        brush
                            .map(|b| b)
                            .unwrap_or_else(|| GetStockObject(5 /* NULL_BRUSH */)),
                    ),
                );
                RoundRect(
                    self.dc,
                    r.left,
                    r.top,
                    r.right,
                    r.bottom,
                    radius * 2,
                    radius * 2,
                );
                SelectObject(self.dc, op);
                SelectObject(self.dc, ob);
                DeleteObject(pen);
                if let Some(b) = brush {
                    DeleteObject(b);
                }
            }
            return;
        };
        let (x, y, wd, ht) = (
            r.left as f32,
            r.top as f32,
            (r.right - r.left) as f32,
            (r.bottom - r.top) as f32,
        );
        unsafe {
            if let Some(c) = fill {
                let p = Self::rr_path(a, x, y, wd, ht, radius as f32);
                self.fill_path(a, p, c);
                (a.delete_path)(p);
            }
            if let Some(c) = line {
                let p = Self::rr_path(a, x + 0.5, y + 0.5, wd - 1.0, ht - 1.0, radius as f32 - 0.5);
                self.stroke_path(a, p, c, 1.0, false);
                (a.delete_path)(p);
            }
        }
        self.flush(a);
    }

    pub fn circle(&self, r: &RECT, fill: u32) {
        let Some(a) = self.gp() else {
            unsafe {
                let brush = CreateSolidBrush(rgb(fill));
                let (op, ob) = (
                    SelectObject(self.dc, GetStockObject(8 /* NULL_PEN */)),
                    SelectObject(self.dc, brush),
                );
                Ellipse(self.dc, r.left, r.top, r.right, r.bottom);
                SelectObject(self.dc, op);
                SelectObject(self.dc, ob);
                DeleteObject(brush);
            }
            return;
        };
        unsafe {
            let mut b: *mut c_void = null_mut();
            (a.solid_fill)(argb(fill), &mut b);
            (a.fill_ellipse)(
                self.g,
                b,
                r.left as f32,
                r.top as f32,
                (r.right - r.left) as f32,
                (r.bottom - r.top) as f32,
            );
            (a.delete_brush)(b);
        }
        self.flush(a);
    }

    /// One glyph of the system icon font in a square of `sz` at (x, y).
    fn icon(&self, code: u16, x: i32, y: i32, sz: i32, color: u32) {
        let r = RECT {
            left: x - s(3),
            top: y - s(3),
            right: x + sz + s(3),
            bottom: y + sz + s(3),
        };
        let t = String::from_utf16_lossy(&[code]);
        text(
            self.dc,
            &t,
            &r,
            if sz > s(24) {
                shared().icon_l
            } else {
                shared().icon_s
            },
            color,
            1, /* DT_CENTER */
        );
    }

    /// A smooth (anti-aliased) line through the points, with round ends and
    /// joins: check marks, dashes and arrows drawn by the program itself.
    pub fn polyline(&self, pts: &[(f32, f32)], color: u32, width: f32) {
        let Some(a) = self.gp() else {
            // No GDI+: the same line with GDI.
            unsafe {
                let pen = CreatePen(
                    0, /* PS_SOLID */
                    (width.round() as i32).max(1),
                    rgb(color),
                );
                let old = SelectObject(self.dc, pen);
                for (i, p) in pts.iter().enumerate() {
                    if i == 0 {
                        MoveToEx(self.dc, p.0.round() as i32, p.1.round() as i32, null_mut());
                    } else {
                        LineTo(self.dc, p.0.round() as i32, p.1.round() as i32);
                    }
                }
                SelectObject(self.dc, old);
                DeleteObject(pen);
            }
            return;
        };
        // Drawn as filled shapes (a quad per segment, a disc at every point,
        // so the ends and joins are round): the same GDI+ calls that draw
        // the rounded boxes, which are known to show.
        unsafe {
            let half = width / 2.0;
            let mut brush: *mut c_void = null_mut();
            (a.solid_fill)(argb(color), &mut brush);
            for pair in pts.windows(2) {
                let (x0, y0, x1, y1) = (pair[0].0, pair[0].1, pair[1].0, pair[1].1);
                let (dx, dy) = (x1 - x0, y1 - y0);
                let len = (dx * dx + dy * dy).sqrt();
                if len < 0.01 {
                    continue;
                }
                let (nx, ny) = (-dy / len * half, dx / len * half);
                let mut p: *mut c_void = null_mut();
                (a.path)(0 /* FillModeAlternate */, &mut p);
                (a.line)(p, x0 + nx, y0 + ny, x1 + nx, y1 + ny);
                (a.line)(p, x1 + nx, y1 + ny, x1 - nx, y1 - ny);
                (a.line)(p, x1 - nx, y1 - ny, x0 - nx, y0 - ny);
                (a.close)(p);
                (a.fill_path)(self.g, brush, p);
                (a.delete_path)(p);
            }
            for &(x, y) in pts {
                (a.fill_ellipse)(self.g, brush, x - half, y - half, width, width);
            }
            (a.delete_brush)(brush);
        }
        self.flush(a);
    }

    /// A check mark in a square of `size` pixels at (x, y).
    pub fn tick(&self, x: i32, y: i32, size: i32, color: u32) {
        self.icon(0xE73E, x, y, size, color);
    }

    /// A small chevron pointing down (the arrow of a selector), centered at
    /// (cx, cy).
    pub fn chevron(&self, cx: i32, cy: i32, color: u32) {
        self.icon(0xE70D, cx - s(8), cy - s(8), s(16), color);
    }

    /// A folder.
    pub fn folder(&self, x: i32, y: i32, sz: i32, color: u32) {
        self.icon(0xE8D5, x, y, sz, color);
    }

    /// A file.
    pub fn file(&self, x: i32, y: i32, sz: i32, color: u32) {
        self.icon(0xE7C3, x, y, sz, color);
    }

    /// A symbolic link.
    pub fn symlink(&self, x: i32, y: i32, sz: i32, color: u32) {
        self.icon(0xE71B, x, y, sz, color);
    }
}

impl Drop for Gfx {
    fn drop(&mut self) {
        if let Some(a) = self.gp() {
            unsafe { (a.delete_graphics)(self.g) };
        }
    }
}

/// How a button looks.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The main action of the page: a solid accent fill.
    Primary,
    /// A normal action: card fill, 1 px outline.
    Secondary,
    /// A destructive action: the red of the error tone, also when hot.
    Danger,
}

thread_local! {
    static KEYBOARD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether the last input was the keyboard (Tab, arrows): only then is the
/// focus ring drawn.
pub fn keyboard_used() -> bool {
    KEYBOARD.with(std::cell::Cell::get)
}

/// Notes the input of a message: Tab or an arrow turns the focus ring on, a
/// mouse click turns it off. Returns true when the state changed.
pub fn note_input(msg: u32, wparam: usize) -> bool {
    let now = match msg {
        0x0100 /* WM_KEYDOWN */ if matches!(wparam as u16, 0x09 | 0x25..=0x28) => true,
        0x0201 | 0x0204 /* WM_LBUTTONDOWN, WM_RBUTTONDOWN */ => false,
        _ => return false,
    };
    KEYBOARD.with(|k| k.replace(now)) != now
}

/// The state of a button: the pointer over it, the keyboard focus, and
/// whether it can be pressed.
#[derive(Clone, Copy)]
pub struct BtnState {
    pub hot: bool,
    pub focus: bool,
    pub enabled: bool,
}

/// The label font of a button kind (the same for measuring and drawing).
pub fn button_font(f: &Fonts, kind: Kind) -> HFONT {
    match kind {
        Kind::Primary | Kind::Danger => f.name,
        Kind::Secondary => f.lead,
    }
}

/// A color (0xRRGGBB) with each channel scaled to `pct` percent.
fn shade(c: u32, pct: u32) -> u32 {
    let ch = |shift: u32| (((c >> shift) & 0xFF) * pct / 100).min(0xFF) << shift;
    ch(16) | ch(8) | ch(0)
}

/// A button: 6 px corners, an accent fill for the main action, a 1 px
/// outline for the others; the keyboard focus is a second outline inside.
pub fn button(
    dc: HDC,
    g: &Gfx,
    pal: &Pal,
    f: &Fonts,
    r: &RECT,
    label: &str,
    kind: Kind,
    st: BtnState,
) {
    let rad = s(6);
    let red = pal.tone(Shape::Err).1;
    let fg = match kind {
        Kind::Primary | Kind::Danger => pal.primary_fg,
        Kind::Secondary => pal.ink,
    };
    let fg = if st.enabled { fg } else { pal.dim };
    if pal.hc {
        let (fill, line) = match kind {
            Kind::Primary | Kind::Danger => (pal.primary_bg, None),
            Kind::Secondary => (pal.card, Some(pal.btn_line)),
        };
        g.round(r, rad, Some(fill), line);
    } else if !st.enabled && matches!(kind, Kind::Primary | Kind::Danger) {
        g.round(r, rad, Some(pal.btn_off), Some(pal.btn_off_line));
    } else {
        match kind {
            Kind::Primary => {
                let fill = if st.hot && st.enabled {
                    pal.primary_hot
                } else {
                    pal.primary_bg
                };
                g.round(r, rad, Some(fill), None);
            }
            Kind::Danger => {
                // Hovered, the red goes darker (as the blue of the main
                // button does), so it shows that it answers the pointer.
                let fill = if st.hot && st.enabled {
                    shade(red, 80)
                } else {
                    red
                };
                g.round(r, rad, Some(fill), None);
            }
            Kind::Secondary => {
                let fill = if !st.enabled {
                    pal.btn_off
                } else if st.hot {
                    pal.btn_hot
                } else {
                    pal.card
                };
                g.round(
                    r,
                    rad,
                    Some(fill),
                    Some(if st.enabled {
                        pal.btn_line
                    } else {
                        pal.btn_off_line
                    }),
                );
            }
        }
    }
    // The keyboard focus: a 2 px ring outside the button, only after the
    // person has used the keyboard (not on opening, hovering or clicking).
    if st.focus && st.enabled && keyboard_used() {
        for d in [s(2), s(3)] {
            let ring = RECT {
                left: r.left - d,
                top: r.top - d,
                right: r.right + d,
                bottom: r.bottom + d,
            };
            g.round(&ring, rad + d, None, Some(pal.ink));
        }
    }
    let font = button_font(f, kind);
    text(dc, label, r, font, fg, 0x1 /* DT_CENTER */);
}

/// A toggle switch (the settings cards): a rounded track with a knob, the
/// accent color when on. Returns its full width (track + label is the
/// caller's).
pub fn switch(g: &Gfx, pal: &Pal, x: i32, cy: i32, on: bool, enabled: bool) -> i32 {
    let h = s(20);
    let wd = s(40);
    let y = cy - h / 2;
    let r = RECT {
        left: x,
        top: y,
        right: x + wd,
        bottom: y + h,
    };
    if pal.hc {
        g.round(
            &r,
            h / 2,
            Some(if on { pal.primary_bg } else { pal.card }),
            Some(pal.btn_line),
        );
    } else if !enabled {
        g.round(&r, h / 2, Some(pal.btn_off), Some(pal.btn_off_line));
    } else if on {
        g.round(&r, h / 2, Some(pal.accent), None);
    } else {
        g.round(&r, h / 2, Some(pal.card), Some(pal.btn_line));
    }
    let d = h - s(6);
    let kx = if on { x + wd - s(3) - d } else { x + s(3) };
    g.circle(
        &RECT {
            left: kx,
            top: y + s(3),
            right: kx + d,
            bottom: y + s(3) + d,
        },
        if pal.hc || (enabled && on) {
            pal.primary_fg
        } else {
            pal.dim
        },
    );
    wd
}

// ---------------------------------------------------------------------------------------------------------------
// Native controls (the theme of the scroll bars and the EDIT boxes)
// ---------------------------------------------------------------------------------------------------------------

/// Gives one native control the matching system theme (dark scroll bars,
/// edit and button frames).
fn skin_control(h: HWND, class: &str) {
    let hc = Pal::get().hc;
    let d = dark() && !hc;
    let theme = |name: &str| unsafe {
        let nn = w(name);
        SetWindowTheme(h, nn.as_ptr(), std::ptr::null());
    };
    match class.to_ascii_lowercase().as_str() {
        "edit" | "combobox" => {
            if d {
                theme("DarkMode_CFD");
            } else {
                unsafe { SetWindowTheme(h, std::ptr::null(), std::ptr::null()) };
            }
        }
        // The pages drawn by the program itself keep the native scroll bar:
        // it follows the theme like the list's.
        "rawfsmanagerpages" | "rawfsmanagerfiles" | "rawfsmanagerlog" | "rawfsmanagerpreview" => {
            // A scroll bar only turns dark in a window that opted in.
            allow_dark_window(h, d);
            theme(if d { "DarkMode_Explorer" } else { "Explorer" });
            unsafe {
                // SWP_NOSIZE | NOMOVE | NOZORDER | NOACTIVATE | FRAMECHANGED
                SetWindowPos(h, null_mut(), 0, 0, 0, 0, 0x1 | 0x2 | 0x4 | 0x10 | 0x20);
            }
        }
        _ => {}
    }
}

/// AllowDarkModeForWindow: uxtheme.dll exports it only by number (133).
/// When it is missing the scroll bars stay light.
fn allow_dark_window(h: HWND, on: bool) {
    unsafe {
        let name = w("uxtheme.dll");
        let lib = LoadLibraryW(name.as_ptr());
        if lib.is_null() {
            return;
        }
        if let Some(f) = GetProcAddress(lib, 133usize as *const u8) {
            type Allow = unsafe extern "system" fn(HWND, i32) -> i32;
            let allow: Allow = core::mem::transmute(f);
            allow(h, on as i32);
        }
    }
}

unsafe extern "system" fn skin_child(h: HWND, _: isize) -> i32 {
    let mut buf = [0u16; 40];
    let n = GetClassNameW(h, buf.as_mut_ptr(), 40) as usize;
    skin_control(h, &String::from_utf16_lossy(&buf[..n]));
    1
}

/// The dark title bar (documented DWM attribute 20, found by name so the exe
/// has no import for dwmapi) plus the program's own caption colors on
/// Windows 11.
fn title_bar(hwnd: HWND, on: bool) {
    type F = unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32;
    let name = w("dwmapi.dll");
    unsafe {
        let lib = LoadLibraryW(name.as_ptr());
        if lib.is_null() {
            return;
        }
        let mut n = b"DwmSetWindowAttribute".to_vec();
        n.push(0);
        let Some(f) = GetProcAddress(lib, n.as_ptr()) else {
            return;
        };
        let set: F = core::mem::transmute(f);
        let v = on as u32;
        set(hwnd, 20, &v as *const u32 as *const c_void, 4);
        let pal = Pal::get();
        if !pal.hc {
            let (cap, txt) = (rgb(pal.card), rgb(pal.ink));
            set(hwnd, 35, &cap as *const u32 as *const c_void, 4);
            set(hwnd, 34, &rgb(pal.div) as *const u32 as *const c_void, 4);
            set(hwnd, 36, &txt as *const u32 as *const c_void, 4);
        } else {
            let default = 0xFFFF_FFFFu32;
            for attr in [34u32, 35, 36] {
                set(hwnd, attr, &default as *const u32 as *const c_void, 4);
            }
        }
    }
}

/// The icon of the program in the caption of `hwnd` (the small size).
pub fn caption_icon(hwnd: HWND) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, LoadImageW, SM_CXSMICON, SM_CYSMICON, SendMessageW,
    };
    unsafe {
        let icon = LoadImageW(
            GetModuleHandleW(std::ptr::null()),
            1 as windows_sys::core::PCWSTR,
            1, /* IMAGE_ICON */
            GetSystemMetrics(SM_CXSMICON),
            GetSystemMetrics(SM_CYSMICON),
            0x8000, /* LR_SHARED */
        );
        if !icon.is_null() {
            SendMessageW(
                hwnd,
                0x80, /* WM_SETICON */
                0,    /* ICON_SMALL */
                icon as isize,
            );
        }
    }
}

unsafe extern "system" fn native_dialog_hook(code: i32, wp: usize, lp: isize) -> isize {
    use windows_sys::Win32::UI::WindowsAndMessaging::CallNextHookEx;
    if code == 5
    /* HCBT_ACTIVATE */
    {
        let h = wp as HWND;
        let mut buf = [0u16; 16];
        let n = unsafe { GetClassNameW(h, buf.as_mut_ptr(), 16) } as usize;
        if String::from_utf16_lossy(&buf[..n]) == "#32770" {
            // Light theme only: the body of a native dialog stays light.
            if !dark() {
                title_bar(h, false);
            }
            caption_icon(h);
        }
    }
    unsafe { CallNextHookEx(null_mut(), code, wp, lp) }
}

/// Runs a native dialog (open file, choose folder) with the caption of the
/// program: its icon and, in the light theme, its caption colors, instead of
/// the accent color of Windows.
pub fn with_native_caption<R>(show: impl FnOnce() -> R) -> R {
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SetWindowsHookExW, UnhookWindowsHookEx};
    // SAFETY: a thread hook that lives only while `show` runs, removed after.
    let hook = unsafe {
        SetWindowsHookExW(
            5, /* WH_CBT */
            Some(native_dialog_hook),
            null_mut(),
            GetCurrentThreadId(),
        )
    };
    let out = show();
    if !hook.is_null() {
        unsafe { UnhookWindowsHookEx(hook) };
    }
    out
}

/// A window and everything in it: dark or light title bar, and a theme for
/// every native control.
pub fn skin(hwnd: HWND) {
    title_bar(hwnd, dark() && !Pal::get().hc);
    unsafe { EnumChildWindows(hwnd, Some(skin_child), 0) };
}

/// Dark pop-up menus (two entry points of uxtheme.dll that exist only by
/// number). Optional: when they are missing the menus stay light.
pub fn dark_menus() {
    unsafe {
        let name = w("uxtheme.dll");
        let h = LoadLibraryW(name.as_ptr());
        if h.is_null() {
            return;
        }
        if let Some(f) = GetProcAddress(h, 135usize as *const u8) {
            type Mode = unsafe extern "system" fn(i32) -> i32;
            let mode: Mode = core::mem::transmute(f);
            // 2 = force dark, 3 = force light
            mode(if dark() { 2 } else { 3 });
        }
        // RefreshImmersiveColorPolicyState (104).
        if let Some(f) = GetProcAddress(h, 104usize as *const u8) {
            type Refresh = unsafe extern "system" fn();
            let refresh: Refresh = core::mem::transmute(f);
            refresh();
        }
        if let Some(f) = GetProcAddress(h, 136usize as *const u8) {
            type Flush = unsafe extern "system" fn();
            let flush: Flush = core::mem::transmute(f);
            flush();
        }
    }
}

/// The system message font (Segoe UI at the current DPI), for native EDIT
/// controls.
///
/// One font per DPI is made and kept for the life of the process: the
/// dialogs never delete what they set, so a new font per call leaked GDI
/// objects with every dialog opened.
pub fn system_message_font() -> HFONT {
    static CACHE: std::sync::Mutex<Vec<(u32, isize)>> = std::sync::Mutex::new(Vec::new());
    let d = dpi() as u32;
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&(_, f)) = c.iter().find(|e| e.0 == d) {
        return f as HFONT;
    }
    let f = make_system_message_font();
    c.push((d, f as isize));
    f
}

fn make_system_message_font() -> HFONT {
    unsafe {
        let mut ncm: NONCLIENTMETRICSW = core::mem::zeroed();
        // SystemParametersInfoForDpi when it is there; the plain call
        // otherwise (the process DPI awareness covers the difference).
        let nc_size = size_of::<NONCLIENTMETRICSW>() as u32;
        let name = w("user32.dll");
        let lib = LoadLibraryW(name.as_ptr());
        let mut done = false;
        if !lib.is_null() {
            let mut n = b"SystemParametersInfoForDpi".to_vec();
            n.push(0);
            if let Some(f) = GetProcAddress(lib, n.as_ptr()) {
                type SpiDpi = unsafe extern "system" fn(u32, u32, *mut c_void, u32, u32) -> i32;
                let spi: SpiDpi = core::mem::transmute(f);
                if spi(
                    0x002A, /* SPI_GETNONCLIENTMETRICS */
                    nc_size,
                    (&mut ncm as *mut NONCLIENTMETRICSW).cast::<c_void>(),
                    0,
                    dpi() as u32,
                ) != 0
                {
                    done = true;
                }
            }
        }
        if !done {
            SystemParametersInfoW(
                0x002A,
                nc_size,
                (&mut ncm as *mut NONCLIENTMETRICSW).cast::<c_void>(),
                0,
            );
        }
        CreateFontIndirectW(&ncm.lfMessageFont)
    }
}
