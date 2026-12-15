//! Editing a file of the volume in place: the file is extracted to a private
//! folder in the temp area of Windows, opened with the program the user has
//! for it, and every time that program saves, the new content goes back into
//! the volume (the file is replaced as one atomic change). This module keeps
//! the sessions and decides when a saved file is ready to go back; the
//! window code extracts, opens and imports.
//!
//! A change is ready when the file differs from what was sent last and has
//! been quiet for a moment (editors write a temporary file and rename it, or
//! write in pieces) and can be opened for reading.
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// From this size the user is asked before the file is extracted (the whole
/// file goes through the temp area and back at every save).
pub const BIG_EDIT_SIZE: u64 = 512 << 20;

/// How the window tells the free bytes of the disk that holds a path (the
/// library itself has no unsafe code; the window sets this at start).
pub static FREE_SPACE: std::sync::OnceLock<fn(&Path) -> Option<u64>> = std::sync::OnceLock::new();

/// Free bytes on the disk that holds `path` (None when it cannot be told).
pub fn free_space(path: &Path) -> Option<u64> {
    FREE_SPACE.get().and_then(|f| f(path))
}

/// Room a working copy of `size` bytes needs: the file, and a margin for the
/// editor's own temporary files and backups.
pub fn space_needed(size: u64) -> u64 {
    size.saturating_add(size / 8).saturating_add(64 << 20)
}

/// How long a changed file must stay as it is before it is sent back.
const QUIET: Duration = Duration::from_millis(1500);
/// Wait before a change that failed to save is sent again.
const RETRY_PAUSE: Duration = Duration::from_secs(10);
/// The pause doubles at each failure in a row, up to this.
const RETRY_PAUSE_MAX: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Stamp {
    len: u64,
    mtime: Option<SystemTime>,
}

fn stamp(p: &Path) -> Option<Stamp> {
    let m = std::fs::metadata(p).ok()?;
    if !m.is_file() {
        return None;
    }
    Some(Stamp {
        len: m.len(),
        mtime: m.modified().ok(),
    })
}

/// One file being edited.
pub struct Session {
    /// The volume it belongs to (see `App::volume_key`).
    pub volume: String,
    /// Folder of the volume that holds the file.
    pub folder: String,
    /// Name of the file in that folder.
    pub name: String,
    /// The working copy.
    pub local: PathBuf,
    /// The private folder that holds it.
    dir: PathBuf,
    /// What was extracted or sent last.
    base: Stamp,
    /// The base before the last hand-over (back in place if it fails).
    prev: Stamp,
    /// What was seen at the last look, and since when it has not changed.
    seen: Stamp,
    quiet_since: Instant,
    /// Failures in a row of the hand-over (the pause grows with them).
    failures: u32,
}

impl Session {
    /// The working copy differs from what the volume holds.
    fn pending(&self) -> bool {
        stamp(&self.local).is_some_and(|s| s != self.base)
    }
}

/// A working copy left behind because it holds a change that never went back.
pub struct Leftover {
    pub name: String,
    pub local: PathBuf,
}

#[derive(Default)]
pub struct Edits {
    sessions: Vec<Session>,
    counter: u32,
}

/// Where the working copies live.
pub fn root() -> PathBuf {
    std::env::temp_dir().join("RawFSManager").join("edit")
}

impl Edits {
    /// A new private folder for one working copy.
    pub fn make_dir(&mut self) -> std::io::Result<PathBuf> {
        self.counter += 1;
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let dir = root().join(format!("{}-{stamp}-{}", std::process::id(), self.counter));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    /// Starts watching an extracted file. `local` must be inside `dir`.
    pub fn add(&mut self, volume: &str, folder: &str, name: &str, dir: &Path, local: &Path, now: Instant) -> bool {
        let Some(s) = stamp(local) else { return false };
        self.sessions.retain(|x| x.local != local);
        self.sessions.push(Session {
            volume: volume.to_string(),
            folder: folder.to_string(),
            name: name.to_string(),
            local: local.to_path_buf(),
            dir: dir.to_path_buf(),
            base: s,
            prev: s,
            seen: s,
            quiet_since: now,
            failures: 0,
        });
        true
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Saved changes that have not gone back yet.
    pub fn waiting(&self) -> usize {
        self.sessions.iter().filter(|s| s.pending()).count()
    }

    /// Every session belongs to `volume`.
    pub fn only(&self, volume: &str) -> bool {
        self.sessions.iter().all(|s| s.volume == volume)
    }

    /// The working copy of a file already being edited.
    pub fn find(&self, volume: &str, folder: &str, name: &str) -> Option<PathBuf> {
        self.sessions
            .iter()
            .find(|s| s.volume == volume && s.folder == folder && s.name == name && s.local.exists())
            .map(|s| s.local.clone())
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// The first session of `volume` whose file was saved and is quiet.
    pub fn ready(&mut self, volume: &str, now: Instant) -> Option<usize> {
        for (i, s) in self.sessions.iter_mut().enumerate() {
            if s.volume != volume {
                continue;
            }
            let Some(cur) = stamp(&s.local) else { continue };
            if cur != s.seen {
                s.seen = cur;
                s.quiet_since = now;
                continue;
            }
            if cur != s.base
                && now.saturating_duration_since(s.quiet_since) >= QUIET
                && std::fs::File::open(&s.local).is_ok()
            {
                return Some(i);
            }
        }
        None
    }

    /// What goes back for session `i`: folder, name and the working copy.
    pub fn job(&self, i: usize) -> Option<(String, String, PathBuf)> {
        self.sessions
            .get(i)
            .map(|s| (s.folder.clone(), s.name.clone(), s.local.clone()))
    }

    /// The change of session `i` was handed over: it is the new base.
    pub fn sent(&mut self, i: usize) {
        if let Some(s) = self.sessions.get_mut(i) {
            s.prev = s.base;
            s.base = s.seen;
        }
    }

    /// The change handed over for `local` got into the volume: the pauses of
    /// the failures before it are forgotten.
    pub fn confirmed(&mut self, local: &Path) {
        if let Some(s) = self.sessions.iter_mut().find(|s| s.local == local) {
            s.failures = 0;
        }
    }

    /// The change handed over for `local` did not get into the volume: it is
    /// pending again (and so reported, not deleted, if the volume is left),
    /// and goes back out after a pause.
    pub fn failed(&mut self, local: &Path) {
        if let Some(s) = self.sessions.iter_mut().find(|s| s.local == local) {
            s.base = s.prev;
            s.failures = s.failures.saturating_add(1);
            let pause = RETRY_PAUSE
                .saturating_mul(1 << (s.failures - 1).min(5))
                .min(RETRY_PAUSE_MAX);
            s.quiet_since = Instant::now() + pause;
        }
    }

    /// Ends the sessions of other volumes (all of them with `keep` None):
    /// their folders are deleted when nothing is waiting to go back and the
    /// editor has let go of them; one with an unsent change stays in the temp
    /// area and is reported, once.
    pub fn sweep(&mut self, keep: Option<&str>) -> Vec<Leftover> {
        let mut left = Vec::new();
        let mut i = 0;
        while i < self.sessions.len() {
            let s = &self.sessions[i];
            if keep.is_some_and(|k| s.volume == k) {
                i += 1;
                continue;
            }
            if s.pending() {
                left.push(Leftover {
                    name: s.name.clone(),
                    local: s.local.clone(),
                });
                self.sessions.remove(i);
                continue;
            }
            // Still held open by the editor: removal fails, try again later.
            if std::fs::remove_dir_all(&s.dir).is_ok() || !s.dir.exists() {
                self.sessions.remove(i);
            } else {
                i += 1;
            }
        }
        left
    }
}

/// Removes working copies of earlier runs that are over a week old (the
/// folders of this run are not touched).
pub fn clean_old() {
    let Ok(rd) = std::fs::read_dir(root()) else { return };
    let week = Duration::from_secs(7 * 24 * 3600);
    for e in rd.flatten() {
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|d| d > week);
        if old && e.file_type().is_ok_and(|t| t.is_dir()) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(tag: &str) -> (Edits, PathBuf, PathBuf) {
        let mut e = Edits::default();
        let dir = std::env::temp_dir().join(format!("rawfs-edit-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.txt");
        std::fs::write(&f, b"one").unwrap();
        assert!(e.add("vol", "/etc", "a.txt", &dir, &f, Instant::now()));
        (e, dir, f)
    }

    #[test]
    fn room_for_a_copy_is_the_file_and_a_margin() {
        assert_eq!(space_needed(0), 64 << 20);
        assert!(space_needed(800 << 20) > (900 << 20));
        assert_eq!(space_needed(u64::MAX), u64::MAX);
    }

    #[test]
    fn a_saved_file_goes_back_once_it_is_quiet() {
        let (mut e, dir, f) = setup("quiet");
        let t0 = Instant::now();
        assert_eq!(e.ready("vol", t0), None, "nothing changed");
        std::fs::write(&f, b"two!").unwrap();
        assert_eq!(e.ready("vol", t0), None, "seen now, not quiet yet");
        assert_eq!(e.ready("vol", t0 + Duration::from_millis(500)), None);
        assert_eq!(e.ready("vol", t0 + Duration::from_secs(2)), Some(0));
        assert_eq!(e.ready("other", t0 + Duration::from_secs(2)), None, "another volume");
        let (folder, name, local) = e.job(0).unwrap();
        assert_eq!((folder.as_str(), name.as_str()), ("/etc", "a.txt"));
        assert_eq!(local, f);
        e.sent(0);
        assert_eq!(e.ready("vol", t0 + Duration::from_secs(5)), None, "sent: nothing waits");
        std::fs::write(&f, b"three!!").unwrap();
        assert_eq!(e.ready("vol", t0 + Duration::from_secs(6)), None);
        assert_eq!(e.ready("vol", t0 + Duration::from_secs(8)), Some(0), "saved again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_that_keeps_changing_waits() {
        let (mut e, dir, f) = setup("busy");
        let t0 = Instant::now();
        std::fs::write(&f, b"aa").unwrap();
        assert_eq!(e.ready("vol", t0), None);
        std::fs::write(&f, b"aaaa").unwrap();
        assert_eq!(e.ready("vol", t0 + Duration::from_millis(1400)), None, "changed again: the wait restarts");
        assert_eq!(e.ready("vol", t0 + Duration::from_millis(2000)), None);
        assert_eq!(e.ready("vol", t0 + Duration::from_millis(3000)), Some(0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_the_editor_removed_for_a_moment_is_skipped() {
        let (mut e, dir, f) = setup("gone");
        std::fs::remove_file(&f).unwrap();
        assert_eq!(e.ready("vol", Instant::now() + Duration::from_secs(9)), None);
        std::fs::write(&f, b"back").unwrap();
        let t = Instant::now();
        assert_eq!(e.ready("vol", t), None);
        assert_eq!(e.ready("vol", t + Duration::from_secs(2)), Some(0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ending_a_session_deletes_only_what_was_sent() {
        let (mut e, dir, _) = setup("sweep");
        // nothing pending: the folder goes
        assert!(e.sweep(Some("vol")).is_empty());
        assert_eq!(e.len(), 1, "same volume: kept");
        assert!(e.sweep(None).is_empty());
        assert!(e.is_empty());
        assert!(!dir.exists());
        // an unsent change stays
        let (mut e, dir, f2) = setup("sweep2");
        std::fs::write(&f2, b"unsaved work").unwrap();
        let left = e.sweep(None);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].name, "a.txt");
        assert!(f2.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
