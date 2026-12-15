//! Sizes and counts of the folders on screen. They are worked out on a thread
//! with its own read-only handle, only for the folder being shown, cancelled
//! when it changes and kept until the volume is written or reopened.
use crate::appwin;
use rawfscore::app::{DirStat, OpenedVolume, join_path};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{LazyLock, Mutex, MutexGuard};
use windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW;

#[derive(Default)]
struct Cache {
    volume: String,
    /// The folders the running (or last) thread was asked for.
    asked: Vec<String>,
    done: HashMap<String, DirStat>,
}

static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(|| Mutex::new(Cache::default()));
/// A thread works only while its number is the current one.
static CURRENT: AtomicU64 = AtomicU64::new(0);

fn cache() -> MutexGuard<'static, Cache> {
    CACHE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The result for a folder, when it is ready.
pub fn get(path: &str) -> Option<DirStat> {
    cache().done.get(path).copied()
}

/// (folders counted, folders asked) while a count is running.
pub fn progress() -> Option<(usize, usize)> {
    let c = cache();
    let done = c.asked.iter().filter(|d| c.done.contains_key(*d)).count();
    (done < c.asked.len()).then_some((done, c.asked.len()))
}

/// Changes every time the volume is about to change or be opened again.
pub fn generation() -> u64 {
    CURRENT.load(Relaxed)
}

/// Stops the count and forgets every result.
pub fn invalidate() {
    CURRENT.fetch_add(1, Relaxed);
    *cache() = Cache::default();
}

/// Starts counting what the shown folder still misses. Call without the
/// application state lock.
pub fn sync() {
    if appwin::is_busy() {
        return;
    }
    let shown: Option<(OpenedVolume, bool, Vec<String>)> = appwin::with_app(|app| {
        app.target.as_ref()?;
        let vol = app.opened.clone()?;
        let cwd = app.current_path();
        let dirs = app
            .entries
            .iter()
            .filter(|e| e.is_dir && !e.is_symlink)
            .map(|e| join_path(&cwd, &e.name))
            .collect();
        Some((vol, app.allow_dirty, dirs))
    });
    let Some((vol, allow_dirty, dirs)) = shown else {
        invalidate();
        return;
    };
    let key = format!("{}|{}", vol.path, vol.base);
    let (todo, number) = {
        let mut c = cache();
        if c.volume != key {
            *c = Cache {
                volume: key,
                ..Cache::default()
            };
        }
        let todo: Vec<String> = dirs
            .into_iter()
            .filter(|d| !c.done.contains_key(d))
            .collect();
        if todo.iter().all(|d| c.asked.contains(d)) {
            return;
        }
        c.asked = todo.clone();
        (todo, CURRENT.fetch_add(1, Relaxed) + 1)
    };
    appwin::status_refresh();
    let main = appwin::main_hwnd() as usize;
    std::thread::spawn(move || {
        let stop = || CURRENT.load(Relaxed) != number;
        let mut report = |path: &str, st: DirStat| {
            let mut c = cache();
            if CURRENT.load(Relaxed) != number {
                return;
            }
            c.done.insert(path.to_string(), st);
            drop(c);
            unsafe { PostMessageW(main as _, appwin::WM_DIRSTAT, 0, 0) };
        };
        // A volume that cannot be opened again just shows no counts.
        let failed =
            rawfscore::app::dir_stats(&vol, allow_dirty, &todo, &stop, &mut report).is_err();
        if failed && !stop() {
            cache().asked.clear();
            unsafe { PostMessageW(main as _, appwin::WM_DIRSTAT, 0, 0) };
        }
    });
}
