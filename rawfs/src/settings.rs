//! Portable settings: `<exe-name>.ini` in the folder where the exe is.
//!
//! `RawFSManager.exe` therefore keeps its preferences in `RawFSManager.ini`
//! beside it, and the file is renamed together with the program. The format
//! is plain text (`Key=Value`, one per line; `[sections]` and `;` comments
//! allowed), written with CRLF like a Windows INI. It is read defensively,
//! as in DriverStore Manager and Hash Manager: only the first 16 KiB are
//! read, unknown keys are ignored, and any value that is missing or out of
//! range falls back to its default, so a damaged or edited file can never
//! stop the program or put it in an odd state. Writes go through a temporary
//! file and a rename, and never through a symlink or junction. This module
//! has no Windows calls: the rules are testable anywhere.

use std::path::PathBuf;

/// Largest settings file that is read. Anything beyond is ignored.
pub const MAX_BYTES: usize = 16 * 1024;

/// Position and size of the window when it is not maximized, in 96-dpi
/// points (so a change of scale or of monitor does not change how big the
/// window looks).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowState {
    /// Left edge in 96-dpi points.
    pub left: i32,
    /// Top edge in 96-dpi points.
    pub top: i32,
    /// Width in 96-dpi points.
    pub width: i32,
    /// Height in 96-dpi points.
    pub height: i32,
    /// The window was maximized when it closed.
    pub maximized: bool,
}

/// The user preferences kept in the INI file: what a person sets up once
/// and expects to find again. Everything that is chosen for one session
/// (write mode, reading a dirty volume, the source) is not kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Interface language tag (`pt-BR`, ...). Empty = follow the system.
    pub language: String,
    /// Colors: `system` follows Windows, `light` and `dark` force a mode.
    pub theme: String,
    /// Show the operation log panel.
    pub show_log: bool,
    /// Show the file preview panel.
    pub show_preview: bool,
    /// Window rectangle of the last run (or None on the first run).
    pub window: Option<WindowState>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            language: String::new(),
            theme: "system".into(),
            // The window starts lean: panels closed (F3/F4 open them).
            show_log: false,
            show_preview: false,
            window: None,
        }
    }
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

fn parse_int(value: &str, min: i32, max: i32) -> Option<i32> {
    value
        .trim()
        .parse::<i32>()
        .ok()
        .filter(|v| (min..=max).contains(v))
}

fn clamp_str(value: &str, max: usize) -> String {
    let v = value.trim();
    if v.chars().count() > max {
        v.chars().take(max).collect()
    } else {
        v.to_string()
    }
}

/// Reads the text of a settings file and fills `s` with what it says.
/// Unknown keys, bad numbers and out-of-range values are ignored.
pub fn parse(text: &str) -> Settings {
    let mut s = Settings::default();
    let (mut left, mut top, mut width, mut height) = (None, None, None, None);
    let mut maximized = false;
    // Only the first 16 KiB are read (the loader already enforces this for
    // files from disk; a direct parse honors the same rule).
    let limited: &str = if text.len() > MAX_BYTES {
        let mut end = MAX_BYTES;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };
    for line in limited.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with(';') || line.starts_with('[') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        match key {
            "Language" => s.language = clamp_str(value, 16),
            "Theme" => {
                let v = value.trim().to_ascii_lowercase();
                if matches!(v.as_str(), "system" | "light" | "dark") {
                    s.theme = v;
                }
            }
            "ShowLog" => s.show_log = parse_bool(value).unwrap_or(false),
            "ShowPreview" => s.show_preview = parse_bool(value).unwrap_or(false),
            "WindowLeft" => left = parse_int(value, -32000, 32000),
            "WindowTop" => top = parse_int(value, -32000, 32000),
            "WindowWidth" => width = parse_int(value, 400, 20000),
            "WindowHeight" => height = parse_int(value, 300, 20000),
            "WindowMaximized" => maximized = parse_bool(value).unwrap_or(false),
            _ => {}
        }
    }
    if let (Some(left), Some(top), Some(width), Some(height)) = (left, top, width, height) {
        s.window = Some(WindowState {
            left,
            top,
            width,
            height,
            maximized,
        });
    }
    s
}

/// The text written to the settings file.
pub fn to_text(s: &Settings) -> String {
    let flag = |v: bool| if v { "1" } else { "0" };
    let mut t = String::new();
    t.push_str("; Raw FS Manager settings. Edited by the program; invalid values are ignored.\r\n");
    t.push_str("[Options]\r\n");
    t.push_str(&format!("Language={}\r\n", s.language));
    t.push_str(&format!("Theme={}\r\n", s.theme));
    t.push_str(&format!("ShowLog={}\r\n", flag(s.show_log)));
    t.push_str(&format!("ShowPreview={}\r\n", flag(s.show_preview)));
    if let Some(w) = s.window {
        t.push_str("[Window]\r\n");
        t.push_str(&format!(
            "WindowLeft={}\r\nWindowTop={}\r\nWindowWidth={}\r\nWindowHeight={}\r\nWindowMaximized={}\r\n",
            w.left.clamp(-32000, 32000),
            w.top.clamp(-32000, 32000),
            w.width.clamp(400, 20000),
            w.height.clamp(300, 20000),
            flag(w.maximized)
        ));
    }
    t
}

impl Settings {
    /// Loads the settings from the INI beside the executable; the defaults
    /// when the file is missing or unreadable.
    pub fn load() -> Settings {
        match settings_path() {
            Some(path) => match std::fs::read(&path) {
                Ok(bytes) if bytes.len() <= MAX_BYTES => parse(&String::from_utf8_lossy(&bytes)),
                _ => Settings::default(),
            },
            None => Settings::default(),
        }
    }

    /// Saves the settings atomically (temporary file + rename) in the folder
    /// where the exe is. An error means the folder is not writable (or the
    /// path goes through a symlink/junction): the caller reports it once and
    /// the program keeps the values in memory.
    pub fn save(&self) -> Result<(), String> {
        let Some(path) = settings_path() else {
            return Err("settings folder not found".into());
        };
        if let Some(parent) = path.parent() {
            if is_symlinked(parent) {
                return Err("settings directory is a symlink/junction; refusing to write".into());
            }
        }
        if path.exists() && is_symlinked(&path) {
            return Err("settings file is a symlink; refusing to write".into());
        }
        let tmp = path.with_extension("ini.tmp");
        std::fs::write(&tmp, to_text(self)).map_err(|e| e.to_string())?;
        // rename is atomic on the same volume
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })
    }
}

/// `RawFSManager.ini` (the exe's own name) in the folder where the exe is.
/// No fallback folder: the program is portable and its settings follow it.
pub fn settings_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?.to_path_buf();
    let stem = exe.file_stem()?.to_string_lossy();
    Some(dir.join(format!("{stem}.ini")))
}

/// True when the path (or any component of it) is a symbolic link or a
/// Windows junction — we refuse to write settings through those.
fn is_symlinked(path: &std::path::Path) -> bool {
    let mut cur = path.to_path_buf();
    loop {
        if let Ok(md) = std::fs::symlink_metadata(&cur) {
            if md.file_type().is_symlink() {
                return true;
            }
        }
        if !cur.pop() {
            return false;
        }
        if cur == std::path::Path::new("/") || cur.as_os_str().is_empty() {
            return false;
        }
        // On Windows, stop at the drive root (e.g. C:\)
        #[cfg(windows)]
        if cur
            .to_str()
            .map(|s| s.len() <= 3 && s.ends_with('\\'))
            .unwrap_or(false)
        {
            return false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut s = Settings::default();
        s.language = "pt-BR".into();
        s.theme = "dark".into();
        s.show_log = true;
        s.show_preview = true;
        s.window = Some(WindowState {
            left: -10,
            top: 20,
            width: 1200,
            height: 700,
            maximized: true,
        });
        assert_eq!(parse(&to_text(&s)), s);
    }

    #[test]
    fn bad_values_fall_back_to_defaults() {
        let text = "Language=ok\nTheme=weird\nShowLog=maybe\nShowPreview=1\n\
                    WindowLeft=1\nWindowTop=2\nWindowWidth=5\nWindowHeight=700\nnonsense\nUnknown=1\n";
        let s = parse(text);
        assert_eq!(s.language, "ok");
        assert_eq!(s.theme, "system");
        assert!(!s.show_log);
        assert!(s.show_preview);
        // The window needs all four values.
        assert_eq!(s.window, None);
        let ok = parse("WindowLeft=1\nWindowTop=2\nWindowWidth=500\nWindowHeight=400\n");
        assert!(ok.window.is_some());
    }

    #[test]
    fn keys_of_older_files_are_ignored() {
        // Written by earlier builds: nothing here is read any more.
        let s = parse(
            "SettingsVersion=1\nView=icons\nWriteMode=1\nAllowDirty=1\nDragDirect=0\nRail=collapsed\n\
             Source=abc\nTheme=dark\n",
        );
        let mut want = Settings::default();
        want.theme = "dark".into();
        assert_eq!(s, want);
    }

    #[test]
    fn tolerates_bom_comments_and_spaces() {
        let s = parse("\u{feff}; comment\r\n[Options]\r\n Theme = dark \r\nShowLog=1\r\n");
        assert_eq!(s.theme, "dark");
        assert!(s.show_log);
    }

    #[test]
    fn the_file_holds_only_what_is_kept() {
        let text = to_text(&Settings::default());
        for gone in ["View", "WriteMode", "AllowDirty", "DragDirect", "Rail", "Source", "SettingsVersion"] {
            assert!(!text.contains(gone), "{gone} is still written");
        }
    }

    #[test]
    fn window_fit_rule() {
        let fit = |saved, work| fit_window(saved, work, (640, 460), 16);
        // First run: centered, the proportion of the reference window.
        assert_eq!(fit(None, (0, 0, 2560, 1392)), (827, 370, 906, 651));
        // Fits (also with the invisible border): kept exactly.
        assert_eq!(
            fit(Some((100, 50, 1200, 700)), (0, 0, 1920, 1040)),
            (100, 50, 1200, 700)
        );
        assert_eq!(
            fit(Some((-7, 0, 974, 1040)), (0, 0, 1920, 1040)),
            (-7, 0, 974, 1040)
        );
        // Outside: moved to the nearest position, same size.
        assert_eq!(
            fit(Some((1800, 900, 900, 600)), (0, 0, 1920, 1040)),
            (1020, 440, 900, 600)
        );
        // Bigger than the work area: shrunk to it.
        assert_eq!(
            fit(Some((-500, -500, 3000, 2000)), (0, 48, 1920, 1080)),
            (0, 48, 1920, 1032)
        );
    }

    #[test]
    fn extreme_numbers_do_not_overflow() {
        let s =
            parse("WindowLeft=32000\nWindowTop=32000\nWindowWidth=20000\nWindowHeight=20000\n");
        let w = s.window.unwrap();
        let _ = fit_window(
            Some((w.left, w.top, w.width, w.height)),
            (0, 0, 1920, 1040),
            (640, 480),
            16,
        );
    }
}

/// Where the main window opens. `saved` is the window rectangle of the last
/// run (left, top, width, height), `work` the work area of the monitor it
/// would appear on (left, top, right, bottom) and `min` the smallest window,
/// all in the same unit.
///  1. The saved rectangle is kept when it fits inside the work area.
///     `tolerance` units may stick out: Windows gives a window an invisible
///     border of a few pixels.
///  2. A saved rectangle that does not fit is moved to the nearest position
///     inside the work area, and shrunk only if it is bigger than it.
///  3. On the first run the window is centered, 35.4% of the work area wide
///     and 46.8% tall (906 x 651 on 2560 x 1392).
pub fn fit_window(
    saved: Option<(i32, i32, i32, i32)>,
    work: (i32, i32, i32, i32),
    min: (i32, i32),
    tolerance: i32,
) -> (i32, i32, i32, i32) {
    let (work_left, work_top, work_right, work_bottom) = work;
    let work_width = (work_right - work_left).max(1);
    let work_height = (work_bottom - work_top).max(1);
    if let Some((left, top, width, height)) = saved.filter(|r| r.2 > 0 && r.3 > 0) {
        let fits = left >= work_left - tolerance
            && top >= work_top - tolerance
            && left + width <= work_right + tolerance
            && top + height <= work_bottom + tolerance;
        if fits {
            return (left, top, width, height);
        }
        let width = width.min(work_width);
        let height = height.min(work_height);
        return (
            left.clamp(work_left, work_right.max(work_left + width) - width),
            top.clamp(work_top, work_bottom.max(work_top + height) - height),
            width,
            height,
        );
    }
    let width = (work_width * 354 / 1000).max(min.0).min(work_width);
    let height = (work_height * 468 / 1000).max(min.1).min(work_height);
    (
        work_left + (work_width - width) / 2,
        work_top + (work_height - height) / 2,
        width,
        height,
    )
}
