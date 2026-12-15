//! The diagnostic log: one file per run, `.\log\RawFSManager_<start time>.log`,
//! next to the program (the same layout as DriverStore Manager and
//! HashManager).
//!
//! Privacy comes first. The log says what the program did and how it went,
//! so a problem can be found, and nothing about what is on the person's
//! disks: no file or folder names, no paths, no labels, no volume contents,
//! no user name. Callers pass the kind of operation, the filesystem type,
//! counts, sizes, times and error codes; as a second line of defence every
//! line goes through [`scrub`], which hides anything that looks like a path
//! or a quoted name.
//!
//! Logging is best effort: a failure to write never stops the program.
//! Errors are always logged.
#![allow(unsafe_code)] // only `local_now`: GetLocalTime

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::fs_core::FsError;

/// Name used in the log file names.
pub const APP_FILE_NAME: &str = "RawFSManager";
/// Folder (beside the program) that holds the logs.
pub const LOG_DIR_NAME: &str = "log";
/// Extension of a log file.
pub const LOG_EXT: &str = "log";
/// How many log files are kept (the oldest are deleted).
pub const LOGS_KEPT: usize = 30;
/// Longest line written, in characters.
const MAX_LINE: usize = 600;

/// The file of this run; `None` until `init` and when the log folder is refused.
static LOG_FILE: Mutex<Option<PathBuf>> = Mutex::new(None);
/// True once a line could not be written (the person is told once).
static BROKEN: Mutex<bool> = Mutex::new(false);

/// The folder of the program (.exe).
pub fn app_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// The folder of the logs.
pub fn log_dir() -> PathBuf {
    app_dir().join(LOG_DIR_NAME)
}

/// (year, month, day, hour, minute, second) of the local clock (UTC where
/// the system clock API is not available: only the tests run there).
fn local_now() -> (i32, u32, u32, u32, u32, u32) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::SYSTEMTIME;
        use windows_sys::Win32::System::SystemInformation::GetLocalTime;
        // SAFETY: GetLocalTime fills the structure it is given.
        let t = unsafe {
            let mut t: SYSTEMTIME = std::mem::zeroed();
            GetLocalTime(&mut t);
            t
        };
        (
            t.wYear as i32,
            t.wMonth as u32,
            t.wDay as u32,
            t.wHour as u32,
            t.wMinute as u32,
            t.wSecond as u32,
        )
    }
    #[cfg(not(windows))]
    {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (days, rest) = ((secs / 86400) as i64, (secs % 86400) as u32);
        // Civil date from the day count (Howard Hinnant's algorithm).
        let z = days + 719468;
        let era = z.div_euclid(146097);
        let doe = z.rem_euclid(146097);
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        let y = (yoe + era * 400) as i32 + i32::from(m <= 2);
        (y, m, d, rest / 3600, rest % 3600 / 60, rest % 60)
    }
}

/// `yyyy-MM-dd HH:mm:ss`, the same digits on every system.
pub fn timestamp() -> String {
    let (y, mo, d, h, mi, s) = local_now();
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

/// File-name stamp: `yyyyMMdd_HHmmss`.
fn file_stamp() -> String {
    let (y, mo, d, h, mi, s) = local_now();
    format!("{y:04}{mo:02}{d:02}_{h:02}{mi:02}{s:02}")
}

/// True for a symbolic link or a junction (any reparse point): the program
/// runs elevated, so logs (and the deletion of old ones) must not follow one.
pub fn is_link(path: &Path) -> bool {
    let Ok(md) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if md.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT
        if md.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    false
}

/// Fixes the log file of this run (named after the moment the program
/// started) in the folder beside the program, and deletes the oldest logs
/// beyond [`LOGS_KEPT`]. The first lines say what the program is.
pub fn init() {
    init_in(&log_dir());
    info(&format!(
        "{} {} starting; system {} {}",
        crate::APP_NAME,
        crate::APP_VERSION,
        std::env::consts::OS,
        std::env::consts::ARCH,
    ));
}

/// `init` for a given folder (the tests use a temporary one).
pub fn init_in(dir: &Path) {
    let mut slot = LOG_FILE.lock().unwrap_or_else(|e| e.into_inner());
    *slot = None;
    // A link in place of the folder, or of the file, could send the logs
    // (and the removal of old ones) somewhere else.
    if is_link(dir) {
        mark_broken();
        return;
    }
    if std::fs::create_dir_all(dir).is_err() || is_link(dir) {
        mark_broken();
        return;
    }
    prune_logs(dir, LOGS_KEPT);
    let file = dir.join(format!("{APP_FILE_NAME}_{}.{LOG_EXT}", file_stamp()));
    if is_link(&file) {
        mark_broken();
        return;
    }
    *slot = Some(file);
}

fn mark_broken() {
    *BROKEN.lock().unwrap_or_else(|e| e.into_inner()) = true;
}

/// Stops writing (the tests use it to leave nothing behind).
pub fn disable() {
    *LOG_FILE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// True when a line could not be written (or the folder was refused).
pub fn is_broken() -> bool {
    *BROKEN.lock().unwrap_or_else(|e| e.into_inner())
}

/// The log file of this run, when there is one.
pub fn current_file() -> Option<PathBuf> {
    LOG_FILE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Deletes the oldest `RawFSManager_*.log` files of `dir` so that `keep - 1`
/// remain (room for the one of this run). Only regular files with that name
/// pattern are touched: never a folder, a link or another kind of file.
pub fn prune_logs(dir: &Path, keep: usize) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let prefix = format!("{APP_FILE_NAME}_");
    let suffix = format!(".{LOG_EXT}");
    let mut logs: Vec<PathBuf> = rd
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(&suffix))
        })
        .filter(|p| !is_link(p))
        .collect();
    // The name holds the start time, so the name order is the time order.
    logs.sort();
    let excess = (logs.len() + 1).saturating_sub(keep);
    for p in logs.into_iter().take(excess) {
        let _ = std::fs::remove_file(p);
    }
}

/// Makes `text` safe for a log line: one line, no control characters, no
/// paths (anything with a drive letter, a backslash or a leading slash) and
/// no quoted names. Long text is cut.
pub fn scrub(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    // Quoted names first: 'name' and "name" become '<name>'.
    let mut quote: Option<char> = None;
    for c in text.chars() {
        match (quote, c) {
            (None, '\'' | '"') => {
                quote = Some(c);
                out.push_str("'<name>");
            }
            (Some(q), c) if c == q => {
                quote = None;
                out.push('\'');
            }
            (Some(_), _) => {}
            (None, c) => out.push(c),
        }
    }
    if quote.is_some() {
        out.push('\'');
    }
    // Then every word that looks like a path.
    let words: Vec<String> = out
        .split_whitespace()
        .map(|w| {
            let b = w.as_bytes();
            let drive = b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
            if drive || w.contains('\\') || w.starts_with('/') || w.contains("/./") {
                "<path>".to_string()
            } else {
                w.chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect()
            }
        })
        .collect();
    let line = words.join(" ");
    if line.chars().count() > MAX_LINE {
        let cut: String = line.chars().take(MAX_LINE).collect();
        format!("{cut}...")
    } else {
        line
    }
}

fn write(level: &str, message: &str) {
    let file = LOG_FILE.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(file) = file else {
        return;
    };
    let line = format!("{} [{:<5}] {}\r\n", timestamp(), level, scrub(message));
    let done = (|| -> std::io::Result<()> {
        if is_link(&file) {
            return Err(std::io::Error::other("link"));
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&file)?;
        if f.metadata()?.len() == 0 {
            f.write_all(&[0xEF, 0xBB, 0xBF])?; // UTF-8 byte order mark
        }
        f.write_all(line.as_bytes())
    })();
    if done.is_err() {
        mark_broken();
    }
}

/// An information line.
pub fn info(message: &str) {
    write("INFO", message);
}

/// A warning line.
pub fn warn(message: &str) {
    write("WARN", message);
}

/// An error line.
pub fn error(message: &str) {
    write("ERROR", message);
}

/// An I/O error as `kind` and OS code, with no text of the system message
/// (which may carry a name).
pub fn describe_io(e: &std::io::Error) -> String {
    let code = e
        .raw_os_error()
        .map(|c| format!(", OS error {c}"))
        .unwrap_or_default();
    format!("kind {:?}{code}", e.kind())
}

/// An engine error as its kind, the OS code when it is an I/O error, and the
/// engine's own message for the kinds whose message names no file.
pub fn describe_fs(e: &FsError) -> String {
    match e {
        FsError::Io(io) => format!("I/O ({})", describe_io(io)),
        FsError::BadImage(m) => format!("bad image: {m}"),
        FsError::Unsupported(m) => format!("unsupported: {m}"),
        FsError::Dirty(m) => format!("dirty: {m}"),
        FsError::Corrupt(m) => format!("corrupt: {m}"),
        FsError::WriteRefused(m) => format!("write refused: {m}"),
        FsError::NotFound(_) => "not found".to_string(),
        FsError::NotADirectory(_) => "not a directory".to_string(),
        FsError::NotAFile(_) => "not a file".to_string(),
    }
}

/// One failed action: what was being done and why it failed. No subject: the
/// caller never passes a name.
pub fn io_error(action: &str, e: &std::io::Error) {
    error(&format!("{action} failed: {}", describe_io(e)));
}

/// One failed action of the engine.
pub fn fs_error(action: &str, e: &FsError) {
    error(&format!("{action} failed: {}", describe_fs(e)));
}

