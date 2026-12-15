//! Import of "virtual files": entries another program (or another instance of
//! this one) offers through a data object, with a name, maybe a size, and a
//! stream to read the bytes from. Nothing is loaded whole: each file is read a
//! piece at a time straight into the volume, on the same rules as an import
//! of host files (conflict window, progress, cancel, stop at the first write
//! error).

use super::*;
use std::io::Read;

/// One entry of the list a drop offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualEntry {
    /// Position in the list of the source (the `lindex` of its contents).
    pub index: usize,
    /// Path below the drop folder, parts separated by `\` or `/`.
    pub path: String,
    /// A folder (it has no content).
    pub is_dir: bool,
    /// Bytes, when the list says.
    pub size: Option<u64>,
}

/// What `VirtualSource::open` gives: the bytes of one file.
pub struct VirtualStream {
    /// Reads the file to its end.
    pub reader: Box<dyn Read>,
    /// The size the stream itself reports, when it does (used when the list
    /// has none).
    pub size: Option<u64>,
}

/// Where the bytes come from. It is made on the window's thread and used on
/// the worker's, so it may only hold what can cross threads; whatever needs
/// the worker's own thread (COM, for one) is set up in `begin`.
pub trait VirtualSource: Send {
    /// Called on the worker thread before anything is read.
    fn begin(&mut self) -> Result<(), String>;
    /// The stream of the entry that has this `index` in the source's list.
    fn open(&mut self, index: usize) -> Result<VirtualStream, String>;
    /// Called on the worker thread when the import is over; `ok` is false
    /// after an error or a cancel.
    fn end(&mut self, ok: bool);
}

/// A drop of virtual files, ready to run.
pub struct VirtualImport {
    /// The list, folders before what they hold.
    pub entries: Vec<VirtualEntry>,
    /// The folder of the volume that receives them.
    pub dest: String,
    /// Reads the files.
    pub source: Box<dyn VirtualSource>,
}

/// The parts of a path offered by another program, or `None` when any of
/// them could leave the drop folder or is not a name: empty, `.` or `..`, a
/// NUL, or deeper than `MAX_DEPTH`.
pub fn clean_parts(path: &str) -> Option<Vec<&str>> {
    let parts: Vec<&str> = path.split(['\\', '/']).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() || parts.len() as u32 > MAX_DEPTH {
        return None;
    }
    let bad = |s: &&str| *s == "." || *s == ".." || s.contains('\0');
    (!parts.iter().any(bad)).then_some(parts)
}

/// Reads through to the stream, giving up as soon as the user cancels.
struct Watched<'a> {
    inner: std::io::Take<Box<dyn Read>>,
    p: &'a Progress,
}

impl Read for Watched<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.p.cancelled() {
            return Err(std::io::Error::other("cancelled"));
        }
        self.inner.read(buf)
    }
}

impl Task {
    /// Writes the entries of `v` into the volume.
    pub(super) fn import_virtual(&mut self, v: Box<VirtualImport>, p: &Progress) {
        let VirtualImport {
            entries,
            dest,
            mut source,
        } = *v;
        let mut tally = ImportTally::default();
        match source.begin() {
            Err(e) => tally.failed = Some(e),
            Ok(()) => {
                let files = entries.iter().filter(|e| !e.is_dir).count() as u64;
                let bytes: u64 = entries
                    .iter()
                    .filter(|e| !e.is_dir)
                    .filter_map(|e| e.size)
                    .sum();
                p.files_total.store(files, Ordering::Relaxed);
                p.total.store(bytes, Ordering::Relaxed);
                let mut made = HashSet::new();
                for (i, entry) in entries.iter().enumerate() {
                    if p.cancelled() {
                        break;
                    }
                    let more = i + 1 < entries.len();
                    if !self.import_virtual_entry(
                        &mut *source,
                        entry,
                        &dest,
                        more,
                        p,
                        &mut made,
                        &mut tally,
                    ) {
                        break;
                    }
                }
            }
        }
        let ok = tally.failed.is_none() && !tally.cancelled_by_user && !p.cancelled();
        source.end(ok);
        self.reload = true;
        self.status = self.import_summary(tally, p.cancelled());
    }

    /// Makes the folder `path` of the volume unless it is there already;
    /// false when it cannot be made or found.
    fn ensure_folder(&mut self, path: &str, p: &Progress, tally: &mut ImportTally) -> bool {
        p.set_current(path);
        match self.mkdir(path) {
            Ok(()) => {
                tally.dirs += 1;
                true
            }
            Err(e) => {
                // A folder that is already there receives the contents.
                if self.target.as_fs().list(path).is_err() {
                    tally.failed = Some(format!("{path}: {e}"));
                    return false;
                }
                true
            }
        }
    }

    /// One entry; `false` ends the import (a failure or the user's cancel,
    /// noted in `tally`).
    #[allow(clippy::too_many_arguments)]
    fn import_virtual_entry(
        &mut self,
        source: &mut dyn VirtualSource,
        entry: &VirtualEntry,
        dest: &str,
        more: bool,
        p: &Progress,
        made: &mut HashSet<String>,
        tally: &mut ImportTally,
    ) -> bool {
        let Some(parts) = clean_parts(&entry.path) else {
            tally.skipped += 1;
            self.note(LogKind::Err, "ui.log_skipped", &[&entry.path]);
            return true;
        };
        // The folders on the way (the list may leave them out).
        let folders = if entry.is_dir {
            parts.len()
        } else {
            parts.len() - 1
        };
        let mut parent = dest.to_string();
        for part in &parts[..folders] {
            parent = join_path(&parent, part);
            if made.insert(parent.clone()) && !self.ensure_folder(&parent, p, tally) {
                return false;
            }
        }
        if entry.is_dir {
            return true;
        }
        let name = parts[parts.len() - 1];
        let path = join_path(&parent, name);
        p.set_current(&path);
        let stream = match source.open(entry.index) {
            Ok(s) => s,
            Err(e) => {
                tally.skipped += 1;
                self.note(LogKind::Err, "ui.log_read", &[&entry.path, &e]);
                return !p.cancelled();
            }
        };
        let Some(size) = entry.size.or(stream.size) else {
            tally.skipped += 1;
            self.note(LogKind::Err, "ui.log_skipped", &[&entry.path]);
            return true;
        };
        let landed = match self.place_import(&entry.path, size, &path, more) {
            Ok(conflict::Landing::Write {
                path,
                replaced,
                kept_both,
            }) => {
                if replaced {
                    self.note_or(LogKind::Ok, "ui.log_replaced", "Replaced: {0}", &[&path]);
                } else if kept_both {
                    self.note_or(
                        LogKind::Ok,
                        "ui.log_kept_both",
                        "Imported as {1}: {0}",
                        &[&entry.path, &path],
                    );
                }
                path
            }
            Ok(conflict::Landing::Skipped) => {
                tally.skipped += 1;
                self.note_or(
                    LogKind::Info,
                    "ui.log_skipped",
                    "Skipped: {0}",
                    &[&entry.path],
                );
                return true;
            }
            Ok(conflict::Landing::Cancelled) => {
                tally.cancelled_by_user = true;
                return false;
            }
            Err(e) => {
                tally.failed = Some(format!("{path}: {e}"));
                return false;
            }
        };
        let mut reader = Watched {
            inner: stream.reader.take(size),
            p,
        };
        p.begin_write(&landed, size);
        match self.put(&landed, size, &mut reader) {
            Ok(()) => {
                p.end_write();
                tally.files += 1;
                self.note(LogKind::Ok, "ui.log_wrote", &[&landed]);
                true
            }
            Err(e) => {
                if p.cancelled() {
                    tally.cancelled_by_user = true;
                } else {
                    tally.failed = Some(format!("{landed}: {e}"));
                }
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_parts_accepts_nested_names_with_either_separator() {
        assert_eq!(clean_parts("a\\b\\c.txt"), Some(vec!["a", "b", "c.txt"]));
        assert_eq!(clean_parts("a/b"), Some(vec!["a", "b"]));
        assert_eq!(clean_parts("\\x\\\\y\\"), Some(vec!["x", "y"]));
    }

    #[test]
    fn clean_parts_refuses_names_that_leave_the_folder() {
        assert_eq!(clean_parts(""), None);
        assert_eq!(clean_parts("\\"), None);
        assert_eq!(clean_parts("a\\..\\b"), None);
        assert_eq!(clean_parts(".."), None);
        assert_eq!(clean_parts("./a"), None);
        assert_eq!(clean_parts("a\0b"), None);
        let deep = vec!["d"; MAX_DEPTH as usize + 1].join("\\");
        assert_eq!(clean_parts(&deep), None);
    }
}
