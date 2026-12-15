//! Background tasks: what the window asks the worker to do to the open
//! volume (import, delete, rename, move, links, properties, ...) and how each
//! one runs, with progress, cancellation and the rollback of what it started.

use super::*;

/// What the properties window changes in several entries at once:
/// only what the person touched (everything else stays as each entry has it).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Touched {
    /// Mode bits to turn on.
    pub set: u16,
    /// Mode bits to turn off.
    pub clear: u16,
    /// New owner, when it was chosen.
    pub uid: Option<u32>,
    /// New group, when it was chosen.
    pub gid: Option<u32>,
    /// New immutable mark, when it was touched.
    pub immutable: Option<bool>,
    /// New append-only mark, when it was touched.
    pub append: Option<bool>,
    /// Extended attributes to set (`Some`) or remove (`None`) on every entry,
    /// in order. An entry that lacks an attribute to remove is left alone.
    pub attrs: Vec<(String, Option<Vec<u8>>)>,
}

/// A long operation on the open volume.
pub enum TaskOp {
    /// A file saved by the editor goes back over the original, wherever the
    /// window is now.
    SaveEdit {
        /// Folder of the volume that holds the file.
        folder: String,
        /// Name in that folder.
        name: String,
        /// The working copy.
        local: String,
    },
    /// One host file under a new name.
    Import {
        /// Host path.
        local: String,
        /// Name in the folder on screen.
        name: String,
    },
    /// Host files and folders, with everything below them.
    ImportMany(Vec<String>),
    /// The same, into a folder of the volume (a folder row the files were
    /// dropped on) instead of the folder on screen.
    ImportManyTo {
        /// Host paths.
        paths: Vec<String>,
        /// The folder of the volume that receives them.
        dest: String,
    },
    /// "Virtual files" dropped by another program (or another instance),
    /// read from their stream one piece at a time.
    ImportVirtual(Box<VirtualImport>),
    /// A new folder.
    Mkdir(String),
    /// A new, empty subvolume (btrfs) with this name in the folder on screen.
    Subvolume(String),
    /// A new filesystem dataset (ZFS) below the dataset at `parent`;
    /// `props` is `name=value` pairs separated by commas.
    DatasetNew {
        /// Folder of the parent dataset.
        parent: String,
        /// Name of the new dataset.
        name: String,
        /// `name=value` properties.
        props: String,
        /// The passphrase or key of a new encryption root (empty: none).
        /// It lives here only until the task has run.
        secret: String,
    },
    /// A snapshot of the dataset at `path` (and of those below it).
    DatasetSnapshot {
        /// Folder of the dataset.
        path: String,
        /// Name of the snapshot.
        name: String,
        /// Also the datasets below it.
        recursive: bool,
    },
    /// A clone of the snapshot folder `snapshot`, below the dataset at `parent`.
    DatasetClone {
        /// Folder of the snapshot.
        snapshot: String,
        /// Folder of the parent dataset.
        parent: String,
        /// Name of the clone.
        name: String,
    },
    /// Destroys the dataset or snapshot at `path`.
    DatasetDestroy {
        /// Folder of the dataset or snapshot.
        path: String,
        /// Everything below it too.
        recursive: bool,
    },
    /// The selected entry.
    Delete,
    /// Several entries of the folder on screen, by name, one after another;
    /// it stops at the first one that fails.
    DeleteMany(Vec<String>),
    /// Reads the selected file to the end and gives its SHA-256.
    Verify,
    /// `Verify` for several files of the folder on screen, by name (folders
    /// and links among them are left out).
    VerifyMany(Vec<String>),
    /// Compares the selected file, byte by byte, with a host file.
    Compare(String),
    /// Renames or moves the selected entry.
    Rename(String),
    /// Moves several entries of the folder on screen, by name, into a folder
    /// of the volume; it stops at the first one that fails.
    MoveMany {
        /// Names in the folder on screen.
        names: Vec<String>,
        /// The folder that receives them (absolute or relative).
        folder: String,
    },
    /// A symbolic link in the folder on screen.
    Symlink {
        /// What it points to.
        target: String,
        /// Its name.
        name: String,
    },
    /// Another name for the selected file.
    HardLink(String),
    /// A copy of the selected file that shares its data blocks (same volume).
    Reflink(String),
    /// Permissions (octal) and owner (`uid:gid`) of the selected entry.
    Permissions {
        /// Octal mode.
        mode: String,
        /// `uid:gid`.
        owner: String,
        /// The immutable and append-only marks to set together, when the
        /// window changed them.
        protect: Option<(bool, bool)>,
        /// Extended attributes to set (`Some`) or remove (`None`), in order.
        attrs: Vec<(String, Option<Vec<u8>>)>,
    },
    /// Mode, owner and marks of several entries of the folder on screen (by
    /// name): each gets only what was touched.
    PermissionsMany {
        /// Names in the folder on screen.
        names: Vec<String>,
        /// What changes.
        what: Touched,
    },
    /// The immutable and append-only marks of the selected entry.
    Protect {
        /// Immutable.
        immutable: bool,
        /// Append-only.
        append: bool,
    },
    /// Sets an extended attribute; an empty value removes it.
    Attribute {
        /// Full name (`user.x`).
        name: String,
        /// Text of the value.
        value: String,
    },
}

impl TaskOp {
    /// What the operation is, for the log (never its names).
    fn name(&self) -> &'static str {
        match self {
            TaskOp::SaveEdit { .. } => "save edited file",
            TaskOp::Import { .. } => "import file",
            TaskOp::ImportMany(_) | TaskOp::ImportManyTo { .. } => "import files",
            TaskOp::ImportVirtual(_) => "import virtual files",
            TaskOp::Mkdir(_) => "new folder",
            TaskOp::Subvolume(_) => "new subvolume",
            TaskOp::DatasetNew { .. } => "new dataset",
            TaskOp::DatasetSnapshot { .. } => "snapshot",
            TaskOp::DatasetClone { .. } => "clone",
            TaskOp::DatasetDestroy { .. } => "destroy dataset",
            TaskOp::Delete => "delete",
            TaskOp::DeleteMany(_) => "delete several entries",
            TaskOp::Verify => "verify",
            TaskOp::VerifyMany(_) => "verify several files",
            TaskOp::Compare(_) => "compare",
            TaskOp::Rename(_) => "rename",
            TaskOp::MoveMany { .. } => "move several entries",
            TaskOp::Symlink { .. } => "symbolic link",
            TaskOp::HardLink(_) => "hard link",
            TaskOp::Reflink(_) => "reflink copy",
            TaskOp::Permissions { .. } => "permissions",
            TaskOp::PermissionsMany { .. } => "permissions of several entries",
            TaskOp::Protect { .. } => "protection marks",
            TaskOp::Attribute { .. } => "extended attribute",
        }
    }
}

/// Runs the same call on whichever engine is open.
macro_rules! with_engine {
    ($target:expr, $fs:ident => $call:expr) => {
        match $target {
            Target::Ext4($fs) => $call,
            Target::Btrfs($fs) => $call,
            Target::Other($fs) => $call,
            // A volume that is only read cannot take the change.
            Target::Away(_) => Err(FsError::WriteRefused(
                "this volume is opened for reading only".into(),
            )),
        }
    };
}

/// A `TaskOp` with the engine it runs on.
pub struct Task {
    pub(super) target: Target,
    pub(super) op: TaskOp,
    pub(super) lang: Lang,
    pub(super) cwd: String,
    pub(super) entry: Option<Entry>,
    /// The entries of a batch operation (`DeleteMany`, `MoveMany`,
    /// `VerifyMany`).
    pub(super) batch: Vec<Entry>,
    /// What to do when a rename or move finds the name taken.
    pub(super) policy: Policy,
    pub(super) log: Vec<(LogKind, String)>,
    pub(super) status: String,
    pub(super) reload: bool,
    /// The working copy of an edit whose save failed (it goes back to pending).
    pub(super) edit_failed: Option<std::path::PathBuf>,
    /// The working copy of an edit that got into the volume.
    pub(super) edit_saved: Option<std::path::PathBuf>,
}

#[path = "app_import_virtual.rs"]
mod import_virtual;
pub use import_virtual::*;

/// What an import has done so far.
#[derive(Default)]
struct ImportTally {
    files: u64,
    dirs: u64,
    skipped: u64,
    failed: Option<String>,
    cancelled_by_user: bool,
}

/// A host file and its length, to be imported a piece at a time.
pub(super) fn open_sized(path: &std::path::Path) -> std::io::Result<(std::fs::File, u64)> {
    let file = std::fs::File::open(path)?;
    let size = file.metadata()?.len();
    Ok((file, size))
}

/// Files and bytes below the host paths (links are not followed).
pub(super) fn host_size(paths: &[String], p: &Progress) -> (u64, u64) {
    let (mut files, mut bytes) = (0u64, 0u64);
    let mut stack: Vec<(std::path::PathBuf, u32)> = paths.iter().map(|s| (s.into(), 0)).collect();
    while let Some((path, depth)) = stack.pop() {
        if p.cancelled() {
            break;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || depth > MAX_DEPTH {
            continue;
        }
        if meta.is_dir() {
            if let Ok(children) = std::fs::read_dir(&path) {
                stack.extend(children.flatten().map(|c| (c.path(), depth + 1)));
            }
        } else {
            files += 1;
            bytes += meta.len();
        }
    }
    (files, bytes)
}

impl Task {
    /// Sets who answers when a rename or move finds the name taken: the
    /// window's dialog, or a headless resolver. Without one a taken name is
    /// a refusal.
    pub fn set_resolver(&mut self, resolver: Box<dyn conflict::ConflictResolver>) {
        self.policy = Policy::asking(resolver);
    }

    fn say(&self, key: &str, args: &[&dyn std::fmt::Display]) -> String {
        fill(&self.lang, key, args)
    }

    /// Like `note`, with an English text for keys the language files do not
    /// have yet.
    fn note_or(
        &mut self,
        kind: LogKind,
        key: &str,
        fallback: &str,
        args: &[&dyn std::fmt::Display],
    ) {
        if self.lang.tr(key) != key {
            return self.note(kind, key, args);
        }
        let mut line = fallback.to_string();
        for (i, a) in args.iter().enumerate() {
            line = line.replace(&format!("{{{i}}}"), &a.to_string());
        }
        self.log.push((kind, line));
    }

    /// One rename or move under the conflict rules.
    fn move_one(&mut self, from: &str, to: &str, more: bool) -> FsResult<Moved> {
        let policy = &mut self.policy;
        match &mut self.target {
            Target::Ext4(fs) => conflict::move_entry(fs.as_mut(), from, to, policy, more),
            Target::Btrfs(fs) => conflict::move_entry(fs.as_mut(), from, to, policy, more),
            Target::Other(fs) => conflict::move_entry(fs.as_mut(), from, to, policy, more),
            Target::Away(_) => Err(FsError::NotFound(from.to_string())),
        }
    }

    /// Where the host file `from` goes as `to`: the same rules and dialog as
    /// a move when the name is taken.
    fn place_import(
        &mut self,
        from: &str,
        size: u64,
        to: &str,
        more: bool,
    ) -> FsResult<conflict::Landing> {
        let source = Entry {
            name: conflict::split(to).1,
            inode: 0,
            is_dir: false,
            is_symlink: false,
            size,
            mode: 0o644,
            marks: 0,
        };
        let policy = &mut self.policy;
        match &mut self.target {
            Target::Ext4(fs) => conflict::place_import(fs.as_mut(), from, source, to, policy, more),
            Target::Btrfs(fs) => {
                conflict::place_import(fs.as_mut(), from, source, to, policy, more)
            }
            Target::Other(fs) => {
                conflict::place_import(fs.as_mut(), from, source, to, policy, more)
            }
            Target::Away(_) => Err(FsError::NotFound(from.to_string())),
        }
    }

    fn note(&mut self, kind: LogKind, key: &str, args: &[&dyn std::fmt::Display]) {
        let line = self.say(key, args);
        if matches!(kind, LogKind::Err) {
            // Which kind of failure; its details name files, so they stay
            // in the window only.
            crate::applog::error(&format!("operation message {key}"));
        }
        self.log.push((kind, line));
    }

    fn put(&mut self, path: &str, len: u64, data: &mut dyn std::io::Read) -> FsResult<()> {
        match &mut self.target {
            Target::Ext4(fs) => fs.write_from(path, len, data),
            Target::Btrfs(fs) => fs.write_from(path, len, data),
            Target::Other(fs) => fs.write_from(path, len, data),
            Target::Away(a) => a.lookup(path).map(|_| ()),
        }
    }

    fn mkdir(&mut self, path: &str) -> FsResult<()> {
        match &mut self.target {
            Target::Ext4(fs) => fs.make_dir(path),
            Target::Btrfs(fs) => fs.make_dir(path),
            Target::Other(fs) => fs.make_dir(path),
            Target::Away(a) => a.lookup(path).map(|_| ()),
        }
    }

    /// Runs the operation on the calling thread.
    pub fn run(&mut self, p: &Progress) {
        let op = std::mem::replace(&mut self.op, TaskOp::Verify);
        let (what, began) = (op.name(), std::time::Instant::now());
        let errors_before = self
            .log
            .iter()
            .filter(|(k, _)| matches!(k, LogKind::Err))
            .count();
        crate::applog::info(&format!("operation {what} starts"));
        self.run_op(op, p);
        let errors = self
            .log
            .iter()
            .filter(|(k, _)| matches!(k, LogKind::Err))
            .count()
            - errors_before;
        let line = format!(
            "operation {what} ended: {} files, {} bytes, {errors} error(s), cancelled {}, {} ms",
            p.files_done.load(Ordering::Relaxed),
            p.done.load(Ordering::Relaxed),
            p.cancelled(),
            began.elapsed().as_millis()
        );
        if errors > 0 {
            crate::applog::warn(&line);
        } else {
            crate::applog::info(&line);
        }
    }

    fn run_op(&mut self, op: TaskOp, p: &Progress) {
        match op {
            TaskOp::SaveEdit { folder, name, local } => self.save_edit(&folder, &name, &local, p),
            TaskOp::Import { local, name } => self.import_one(local.trim(), name.trim(), p),
            TaskOp::ImportMany(paths) => self.import_many(&paths, p),
            TaskOp::ImportManyTo { paths, dest } => self.import_many_to(&paths, &dest, p),
            TaskOp::ImportVirtual(v) => self.import_virtual(v, p),
            TaskOp::Mkdir(name) => self.new_folder(name.trim(), p),
            TaskOp::Delete => self.delete(p),
            TaskOp::DeleteMany(_) => self.delete_many(p),
            TaskOp::Verify => self.verify(p),
            TaskOp::VerifyMany(_) => self.verify_many(p),
            TaskOp::MoveMany { folder, .. } => self.move_many(&folder, p),
            TaskOp::Compare(local) => self.compare(local.trim(), p),
            TaskOp::PermissionsMany { names, what } => self.permissions_many(&names, &what, p),
            other => self.change(other, p),
        }
    }

    /// Puts the working copy of an edited file over the original (replaced
    /// as one change: an error leaves the original as it was).
    fn save_edit(&mut self, folder: &str, name: &str, local: &str, p: &Progress) {
        let dest = join_path(folder, name);
        p.set_current(&dest);
        let (mut file, size) = match open_sized(std::path::Path::new(local)) {
            Ok(f) => f,
            Err(e) => {
                self.note(LogKind::Err, "ui.log_read", &[&local, &e]);
                self.status = format!("{}: {e}", self.lang.tr("status.import_error"));
                self.edit_failed = Some(std::path::PathBuf::from(local));
                return;
            }
        };
        p.files_total.store(1, Ordering::Relaxed);
        p.total.store(size, Ordering::Relaxed);
        p.begin_write(&dest, size);
        match self.put(&dest, size, &mut file) {
            Ok(()) => {
                p.end_write();
                let line = self.say("ui.log_edit_saved", &[&dest, &size]);
                self.log.push((LogKind::Ok, line));
                self.status = format!("{} {name} ({size} B)", self.lang.tr("ui.edit_saved"));
                // The size on screen changes only when this folder is shown.
                self.reload = self.cwd == folder;
                self.edit_saved = Some(std::path::PathBuf::from(local));
            }
            Err(e) => {
                self.note(LogKind::Err, "ui.log_write", &[&dest, &e]);
                self.status = format!("{}: {e}", self.lang.tr("status.import_error"));
                // The change is still only in the working copy.
                self.edit_failed = Some(std::path::PathBuf::from(local));
            }
        }
    }

    fn import_one(&mut self, local: &str, name: &str, p: &Progress) {
        let dest = join_path(&self.cwd, name);
        p.set_current(&dest);
        let (mut file, size) = match open_sized(std::path::Path::new(local)) {
            Ok(f) => f,
            Err(e) => {
                self.note(LogKind::Err, "ui.log_read", &[&local, &e]);
                self.status = format!("{}: {e}", self.lang.tr("status.import_error"));
                return;
            }
        };
        p.files_total.store(1, Ordering::Relaxed);
        p.total.store(size, Ordering::Relaxed);
        let dest = match self.place_import(local, size, &dest, false) {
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
                        &[&local, &path],
                    );
                }
                path
            }
            Ok(conflict::Landing::Skipped) => {
                self.note_or(LogKind::Info, "ui.log_skipped", "Skipped: {0}", &[&local]);
                return;
            }
            Ok(conflict::Landing::Cancelled) => {
                self.status = self.lang.tr("ui.cancelled");
                return;
            }
            Err(e) => {
                self.note(LogKind::Err, "ui.log_write", &[&dest, &e]);
                self.status = format!("{}: {e}", self.lang.tr("status.import_error"));
                return;
            }
        };
        p.begin_write(&dest, size);
        match self.put(&dest, size, &mut file) {
            Ok(()) => {
                p.end_write();
                let key = match self.target {
                    Target::Btrfs(_) => "ui.log_wrote_btrfs",
                    Target::Ext4(_) => "ui.log_wrote_ext4",
                    _ => "ui.log_wrote_other",
                };
                self.note(LogKind::Ok, key, &[&dest, &size]);
                self.status = format!("{} {name} ({size} B)", self.lang.tr("status.imported"),);
                self.reload = true;
            }
            Err(e) => {
                self.note(LogKind::Err, "ui.log_write", &[&dest, &e]);
                self.status = format!("{}: {e}", self.lang.tr("status.import_error"));
            }
        }
    }

    /// Stops at the first write error, so a volume that is failing is not
    /// written any further.
    fn import_many(&mut self, paths: &[String], p: &Progress) {
        let here = self.cwd.clone();
        self.import_many_to(paths, &here, p);
    }

    /// `import_many` into the folder `parent` of the volume.
    fn import_many_to(&mut self, paths: &[String], parent: &str, p: &Progress) {
        let (total_files, total_bytes) = host_size(paths, p);
        p.files_total.store(total_files, Ordering::Relaxed);
        p.total.store(total_bytes, Ordering::Relaxed);
        let mut tally = ImportTally::default();
        let mut stack: Vec<(std::path::PathBuf, String, u32)> = paths
            .iter()
            .rev()
            .map(|s| (std::path::PathBuf::from(s), parent.to_string(), 0))
            .collect();
        while let Some((local, parent, depth)) = stack.pop() {
            if p.cancelled() {
                break;
            }
            if !self.import_entry(&local, &parent, depth, p, &mut stack, &mut tally) {
                break;
            }
        }
        self.reload = true;
        self.status = self.import_summary(tally, p.cancelled());
    }

    /// The status line after an import (and the log line of a failure).
    fn import_summary(&mut self, tally: ImportTally, cancelled: bool) -> String {
        let ImportTally {
            files,
            dirs,
            skipped,
            failed,
            cancelled_by_user,
        } = tally;
        if let Some(e) = failed {
            self.note(LogKind::Err, "ui.log_write_fail", &[&e]);
            return format!("{}: {e}", self.lang.tr("status.import_error"));
        }
        let mut t = format!(
            "{} {files} {} · {dirs} {}",
            self.lang.tr("status.imported"),
            self.lang.tr("ui.files_word"),
            self.lang.tr("ui.folders_word"),
        );
        if skipped > 0 {
            t.push_str(&format!(" · {skipped} {}", self.lang.tr("ui.skipped_word")));
        }
        if cancelled || cancelled_by_user {
            t = format!("{}: {t}", self.lang.tr("ui.cancelled"));
        }
        t
    }

    /// One entry of an import: a folder is made (its children are put on
    /// `stack`), a file is written. `false` ends the import (a failure or the
    /// user's cancel, noted in `tally`).
    fn import_entry(
        &mut self,
        local: &std::path::Path,
        parent: &str,
        depth: u32,
        p: &Progress,
        stack: &mut Vec<(std::path::PathBuf, String, u32)>,
        tally: &mut ImportTally,
    ) -> bool {
        let name = local.file_name().and_then(|n| n.to_str());
        let meta = std::fs::symlink_metadata(&local);
        let (Some(name), Ok(meta)) = (name, meta) else {
            tally.skipped += 1;
            self.note(LogKind::Err, "ui.log_skipped", &[&local.display()]);
            return true;
        };
        // Links and junctions are not followed.
        if meta.file_type().is_symlink() || depth > MAX_DEPTH {
            tally.skipped += 1;
            return true;
        }
        let dest = join_path(&parent, name);
        if meta.is_dir() {
            p.set_current(&dest);
            match self.mkdir(&dest) {
                Ok(()) => tally.dirs += 1,
                Err(e) => {
                    // A folder that is already there receives the contents.
                    if self.target.as_fs().list(&dest).is_err() {
                        tally.failed = Some(format!("{dest}: {e}"));
                        return false;
                    }
                }
            }
            match std::fs::read_dir(&local) {
                Ok(children) => {
                    for child in children.flatten() {
                        stack.push((child.path(), dest.clone(), depth + 1));
                    }
                }
                Err(e) => {
                    tally.skipped += 1;
                    self.note(LogKind::Err, "ui.log_read", &[&local.display(), &e]);
                }
            }
            return true;
        }
        p.set_current(&dest);
        let (mut file, size) = match open_sized(&local) {
            Ok(f) => f,
            Err(e) => {
                tally.skipped += 1;
                self.note(LogKind::Err, "ui.log_read", &[&local.display(), &e]);
                return true;
            }
        };
        let from = local.display().to_string();
        let dest = match self.place_import(&from, size, &dest, !stack.is_empty()) {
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
                        &[&from, &path],
                    );
                }
                path
            }
            Ok(conflict::Landing::Skipped) => {
                tally.skipped += 1;
                self.note_or(LogKind::Info, "ui.log_skipped", "Skipped: {0}", &[&from]);
                return true;
            }
            Ok(conflict::Landing::Cancelled) => {
                tally.cancelled_by_user = true;
                return false;
            }
            Err(e) => {
                tally.failed = Some(format!("{dest}: {e}"));
                return false;
            }
        };
        p.begin_write(&dest, size);
        match self.put(&dest, size, &mut file) {
            Ok(()) => {
                p.end_write();
                tally.files += 1;
                self.note(LogKind::Ok, "ui.log_wrote", &[&dest]);
            }
            Err(e) => {
                tally.failed = Some(format!("{dest}: {e}"));
                return false;
            }
        }
        true
    }

    fn new_folder(&mut self, name: &str, p: &Progress) {
        let path = join_path(&self.cwd, name);
        p.set_current(&path);
        match self.mkdir(&path) {
            Ok(()) => {
                self.note(LogKind::Ok, "ui.log_mkdir_ok", &[&path]);
                self.status = format!("{} {name}", self.lang.tr("status.folder_created"));
                self.reload = true;
            }
            Err(e) => {
                self.note(LogKind::Err, "ui.log_mkdir", &[&path, &e]);
                self.status = format!("{}: {e}", self.lang.tr("status.mkdir_error"));
            }
        }
    }

    /// A rename or move for `change`: None when it was skipped or cancelled
    /// (the status says so), else how it went.
    fn rename_for_change(&mut self, path: &str, to: &str, here: &str) -> Option<FsResult<()>> {
        Some(        match self.move_one(path, to, false) {
            Ok(Moved::Skipped) => {
                self.note_or(LogKind::Info, "ui.log_skipped", "Skipped: {0}", &[&here]);
                self.status = self.lang.tr("ui.cancelled");
                return None;
            }
            Ok(Moved::Cancelled) => {
                self.status = self.lang.tr("ui.cancelled");
                return None;
            }
            Ok(Moved::Replaced) => {
                self.note_or(LogKind::Ok, "ui.log_replaced", "Replaced: {0}", &[&to]);
                Ok(())
            }
            Ok(Moved::KeptBoth(name)) => {
                self.note_or(
                    LogKind::Ok,
                    "ui.log_kept_both",
                    "Moved as {1}: {0}",
                    &[&here, &name],
                );
                Ok(())
            }
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        })
    }

    /// Mode, owner, marks and attributes of one entry. Linux refuses every
    /// other change while a mark stands: a marked entry is freed first and
    /// gets its final marks last (and its old ones back if something fails).
    fn apply_permissions(
        &mut self,
        path: &str,
        mode: u16,
        (uid, gid): (u32, u32),
        protect: Option<(bool, bool)>,
        attrs: &[(String, Option<Vec<u8>>)],
    ) -> FsResult<()> {
        with_engine!(&mut self.target, fs => (|| -> FsResult<()> {
                    let before = fs.protection(path)?;
                    // Linux refuses every other change while a mark stands:
                    // a marked entry is freed first and gets its final marks
                    // last (and its old ones back if something fails).
                    let freeing = protect.is_some() && (before.0 || before.1);
                    if freeing {
                        fs.set_protection(path, false, false)?;
                    }
                    let changed = (|| -> FsResult<()> {
                        let caps = fs.property_caps();
                        let (old_mode, old_uid, old_gid) = fs.ownership(path)?;
                        if caps.owner && (old_uid, old_gid) != (uid, gid) {
                            fs.set_owner(path, uid, gid)?;
                        }
                        if caps.modes && old_mode != mode {
                            fs.set_permissions(path, mode)?;
                        }
                        for (name, value) in attrs {
                            fs.set_attribute(path, name.trim(), value.as_deref())?;
                        }
                        Ok(())
                    })();
                    match (changed, protect) {
                        (Ok(()), Some((immutable, append))) => {
                            if immutable || append {
                                fs.set_protection(path, immutable, append)?;
                            }
                            Ok(())
                        }
                        (Ok(()), None) => Ok(()),
                        (Err(e), _) => {
                            if freeing {
                                let _ = fs.set_protection(path, before.0, before.1);
                            }
                            Err(e)
                        }
                    }
        })())
    }

    /// The metadata operations: one engine call each.
    fn change(&mut self, op: TaskOp, p: &Progress) {
        let selected = self.entry.as_ref().map(|e| join_path(&self.cwd, &e.name));
        let here = selected.clone().unwrap_or_else(|| self.cwd.clone());
        p.set_current(&here);
        // A typed path is absolute or relative to the folder on screen.
        let full = |typed: &str| {
            let typed = typed.trim().replace('\\', "/");
            if typed.starts_with('/') {
                typed
            } else {
                join_path(&self.cwd, &typed)
            }
        };
        let path = selected.unwrap_or_default();
        let done: FsResult<()> = match op {
            TaskOp::Rename(to) => {
                let to = full(&to);
                // an existing folder receives the entry
                let to = conflict::inside_if_folder(self.target.as_fs(), &path, &to);
                match self.rename_for_change(&path, &to, &here) {
                    Some(done) => done,
                    None => return,
                }
            }
            TaskOp::Symlink { target, name } => {
                let link = full(&name);
                with_engine!(&mut self.target, fs => fs.symlink(&link, &target))
            }
            TaskOp::Subvolume(name) => {
                let at = full(name.trim());
                p.set_current(&at);
                let made = match &mut self.target {
                    Target::Btrfs(fs) => fs.make_subvolume(&at),
                    _ => Err(FsError::Unsupported(
                        "only btrfs volumes have subvolumes".into(),
                    )),
                };
                if made.is_ok() {
                    self.note_or(LogKind::Ok, "ui.log_subvolume_ok", "subvolume created: {0}", &[&at]);
                    self.reload = true;
                }
                made
            }
            TaskOp::DatasetNew {
                parent,
                name,
                props,
                secret,
            } => {
                let made = match parse_props(&props) {
                    Ok(list) if secret.is_empty() => {
                        dataset_op(&mut self.target, |fs| fs.create_dataset(&parent, name.trim(), &list))
                    }
                    Ok(list) => dataset_op(&mut self.target, |fs| {
                        fs.create_encrypted_dataset(&parent, name.trim(), &list, &secret)
                    }),
                    Err(e) => Err(e),
                };
                // The typed secret does not stay in memory longer than this.
                wipe_string(secret);
                if made.is_ok() {
                    self.note_or(LogKind::Ok, "zfs_create.log_new", "dataset created: {0}", &[&name]);
                    self.reload = true;
                }
                made
            }
            TaskOp::DatasetSnapshot {
                path,
                name,
                recursive,
            } => {
                p.set_current(&path);
                let made = dataset_op(&mut self.target, |fs| fs.snapshot_dataset(&path, name.trim(), recursive));
                if made.is_ok() {
                    self.note_or(LogKind::Ok, "zfs_create.log_snapshot", "snapshot taken: {0}", &[&name]);
                    self.reload = true;
                }
                made
            }
            TaskOp::DatasetClone {
                snapshot,
                parent,
                name,
            } => {
                p.set_current(&snapshot);
                let made = dataset_op(&mut self.target, |fs| fs.clone_snapshot(&snapshot, &parent, name.trim(), &[]));
                if made.is_ok() {
                    self.note_or(LogKind::Ok, "zfs_create.log_clone", "clone created: {0}", &[&name]);
                    self.reload = true;
                }
                made
            }
            TaskOp::DatasetDestroy { path, recursive } => {
                p.set_current(&path);
                // A snapshot goes the deferred way (`zfs destroy -d`): one
                // with holds or clones is marked and goes with the last of
                // them; any other is destroyed at once.
                let mut gone = true;
                let done = dataset_op(&mut self.target, |fs| {
                    let snap = fs
                        .dataset_info(&path)
                        .is_some_and(|i| i.kind == crate::fs_engine::DatasetKind::Snapshot);
                    if snap && !recursive {
                        gone = fs.destroy_snapshot_deferred(&path)?;
                        Ok(())
                    } else {
                        fs.destroy_dataset(&path, recursive)
                    }
                });
                if done.is_ok() {
                    let key = if gone { "zfs_create.log_destroy" } else { "zfs_create.log_destroy_deferred" };
                    let en = if gone { "destroyed: {0}" } else { "marked for deferred destruction: {0}" };
                    self.note_or(LogKind::Ok, key, en, &[&path]);
                    self.reload = true;
                }
                done
            }
            TaskOp::HardLink(name) => {
                let link = full(&name);
                with_engine!(&mut self.target, fs => fs.hard_link(&path, &link))
            }
            TaskOp::Reflink(name) => {
                let copy = full(&name);
                match &mut self.target {
                    Target::Other(fs) => fs.reflink(&path, &copy),
                    _ => Err(FsError::WriteRefused(
                        "this volume cannot share blocks between files".into(),
                    )),
                }
            }
            TaskOp::Permissions {
                mode,
                owner,
                protect,
                attrs,
            } => {
                let mode = u16::from_str_radix(mode.trim(), 8)
                    .ok()
                    .filter(|m| *m <= 0o7777);
                let ids = owner
                    .trim()
                    .split_once(':')
                    .and_then(|(u, g)| Some((u.trim().parse().ok()?, g.trim().parse().ok()?)));
                let (Some(mode), Some((uid, gid))) = (mode, ids) else {
                    self.status = self.lang.tr("ui.bad_mode");
                    return;
                };
                self.apply_permissions(&path, mode, (uid, gid), protect, &attrs)
            }
            TaskOp::Protect { immutable, append } => {
                with_engine!(&mut self.target, fs => fs.set_protection(&path, immutable, append))
            }
            TaskOp::Attribute { name, value } => {
                let value = (!value.is_empty()).then(|| value.into_bytes());
                with_engine!(&mut self.target, fs => fs
                    .set_attribute(&path, name.trim(), value.as_deref()))
            }
            _ => return,
        };
        match done {
            Ok(()) => {
                self.note(LogKind::Ok, "ui.log_changed", &[&here]);
                self.status = self.say("ui.log_changed", &[&here]);
                self.reload = true;
            }
            Err(e) => {
                self.note(LogKind::Err, "ui.log_change", &[&here, &e]);
                self.status = self.say("ui.log_change", &[&here, &e]);
            }
        }
    }

    /// What the properties dialog touched, applied to one entry. A marked
    /// entry is freed first and gets its final marks last (and its old ones
    /// back if something fails).
    fn apply_touched(&mut self, path: &str, what: &Touched) -> FsResult<()> {
        with_engine!(&mut self.target, fs => (|| -> FsResult<()> {
            let before = fs.protection(path)?;
            let want = (
                what.immutable.unwrap_or(before.0),
                what.append.unwrap_or(before.1),
            );
            let marks_change = want != before;
            let freeing = marks_change && (before.0 || before.1);
            if freeing {
                fs.set_protection(path, false, false)?;
            }
            let changed = (|| -> FsResult<()> {
                let (old_mode, old_uid, old_gid) = fs.ownership(path)?;
                let (uid, gid) = (what.uid.unwrap_or(old_uid), what.gid.unwrap_or(old_gid));
                let caps = fs.property_caps();
                if caps.owner && (old_uid, old_gid) != (uid, gid) {
                    fs.set_owner(path, uid, gid)?;
                }
                let old = old_mode & 0o7777;
                let mode = (old | what.set) & !what.clear & 0o7777;
                if caps.modes && mode != old {
                    fs.set_permissions(path, mode)?;
                }
                for (name, value) in &what.attrs {
                    match fs.set_attribute(path, name.trim(), value.as_deref()) {
                        // Removing what an entry does not have changes nothing.
                        Err(FsError::NotFound(_)) if value.is_none() => {}
                        other => other?,
                    }
                }
                Ok(())
            })();
            match changed {
                Ok(()) => {
                    if marks_change && (want.0 || want.1) {
                        fs.set_protection(path, want.0, want.1)?;
                    }
                    Ok(())
                }
                Err(e) => {
                    if freeing {
                        let _ = fs.set_protection(path, before.0, before.1);
                    }
                    Err(e)
                }
            }
        })())
    }

    /// Mode, owner and marks of several entries, each one changed by itself:
    /// a failure of one does not stop the others. A marked entry is freed
    /// first and marked again last, as in a single change.
    fn permissions_many(&mut self, names: &[String], what: &Touched, p: &Progress) {
        p.files_total.store(names.len() as u64, Ordering::Relaxed);
        let (mut done, mut failed) = (0usize, 0usize);
        for name in names {
            if p.cancelled() {
                self.status = self.lang.tr("ui.cancelled");
                break;
            }
            let path = join_path(&self.cwd, name);
            p.set_current(&path);
            let result = self.apply_touched(&path, what);
            match result {
                Ok(()) => done += 1,
                Err(e) => {
                    failed += 1;
                    self.note(LogKind::Err, "ui.log_change", &[&path, &e]);
                }
            }
            p.files_done.fetch_add(1, Ordering::Relaxed);
        }
        if done > 0 {
            self.reload = true;
        }
        if self.status.is_empty() {
            let key = if failed == 0 {
                "ui.changed_many"
            } else {
                "ui.changed_some"
            };
            self.status = self.say(key, &[&done, &(done + failed)]);
            if failed == 0 {
                self.note(LogKind::Ok, key, &[&done, &(done + failed)]);
            }
        }
    }

    /// Byte by byte against a file of this computer.
    fn compare(&mut self, local: &str, p: &Progress) {
        let Some(e) = self.entry.clone() else { return };
        let path = join_path(&self.cwd, &e.name);
        p.set_current(&path);
        p.files_total.store(1, Ordering::Relaxed);
        p.total.store(e.size, Ordering::Relaxed);
        let (mut file, size) = match open_sized(std::path::Path::new(local)) {
            Ok(f) => f,
            Err(err) => {
                self.note(LogKind::Err, "ui.log_read", &[&local, &err]);
                self.status = self.say("ui.log_read", &[&local, &err]);
                return;
            }
        };
        let mut ours = vec![0u8; IO_BUF];
        let mut theirs = vec![0u8; IO_BUF];
        let mut at = 0u64;
        // None: equal; Some(offset): first difference
        let outcome: FsResult<Option<u64>> = loop {
            if p.cancelled() {
                self.status = self.lang.tr("ui.cancelled");
                return;
            }
            let n = match self.target.as_fs().read_file(&path, at, &mut ours) {
                Ok(0) => break Ok((size != at).then_some(at)),
                Ok(n) => n,
                Err(err) => break Err(err),
            };
            let got = match read_up_to(&mut file, &mut theirs[..n]) {
                Ok(got) => got,
                Err(err) => {
                    self.note(LogKind::Err, "ui.log_read", &[&local, &err]);
                    self.status = self.say("ui.log_read", &[&local, &err]);
                    return;
                }
            };
            if let Some(i) = (0..got).find(|&i| ours[i] != theirs[i]) {
                break Ok(Some(at + i as u64));
            }
            if got < n {
                break Ok(Some(at + got as u64));
            }
            at += n as u64;
            p.done.fetch_add(n as u64, Ordering::Relaxed);
        };
        match outcome {
            Ok(None) => {
                self.note(LogKind::Ok, "ui.log_same", &[&path, &local]);
                self.status = self.say("ui.log_same", &[&path, &local]);
            }
            Ok(Some(offset)) => {
                self.note(LogKind::Err, "ui.log_differ", &[&path, &local, &offset]);
                self.status = self.say("ui.log_differ", &[&path, &local, &offset]);
            }
            Err(err) => {
                self.note(LogKind::Err, "ui.log_verify", &[&path, &err]);
                self.status = self.lang.tr("status.verify_fail");
            }
        }
    }

    /// One engine call (btrfs does it in a single transaction), so there is
    /// no partial progress and no cancelling.
    fn delete(&mut self, p: &Progress) {
        let Some(e) = self.entry.clone() else { return };
        let path = join_path(&self.cwd, &e.name);
        p.set_current(&path);
        let done = match &mut self.target {
            Target::Ext4(fs) => fs.delete(&path, e.is_dir),
            Target::Btrfs(fs) => fs.delete(&path, e.is_dir),
            Target::Other(fs) => fs.delete(&path, e.is_dir),
            Target::Away(a) => a.lookup(&path).map(|_| ()),
        };
        match done {
            Ok(()) => {
                self.note(LogKind::Ok, "ui.log_deleted", &[&path]);
                self.status = format!("{} {}", self.lang.tr("status.deleted"), e.name);
                self.reload = true;
            }
            Err(err) => {
                self.note(LogKind::Err, "ui.log_delete", &[&path, &err]);
                self.status = format!("{}: {err}", self.lang.tr("status.delete_error"));
            }
        }
    }

    /// Deletes every entry of the batch, one after another, each in its own
    /// engine call. An error about one entry (not empty, refused, unsupported)
    /// is logged and the others go on; an error of the volume itself (I/O,
    /// corruption, dirty) stops the rest, so a volume that is failing is not
    /// written any further. What was deleted stays deleted.
    fn delete_many(&mut self, p: &Progress) {
        let batch = std::mem::take(&mut self.batch);
        let total = batch.len();
        p.files_total.store(total as u64, Ordering::Relaxed);
        let mut done = 0usize;
        let mut failed: Option<String> = None;
        for e in &batch {
            if p.cancelled() {
                self.status = self.lang.tr("ui.cancelled");
                break;
            }
            let path = join_path(&self.cwd, &e.name);
            p.set_current(&path);
            let result = match &mut self.target {
                Target::Ext4(fs) => fs.delete(&path, e.is_dir),
                Target::Btrfs(fs) => fs.delete(&path, e.is_dir),
                Target::Other(fs) => fs.delete(&path, e.is_dir),
                Target::Away(a) => a.lookup(&path).map(|_| ()),
            };
            match result {
                Ok(()) => {
                    done += 1;
                    p.files_done.fetch_add(1, Ordering::Relaxed);
                    self.note(LogKind::Ok, "ui.log_deleted", &[&path]);
                }
                Err(err) => {
                    self.note(LogKind::Err, "ui.log_delete", &[&path, &err]);
                    p.files_done.fetch_add(1, Ordering::Relaxed);
                    failed = Some(err.to_string());
                    if volume_failed(&err) {
                        self.status = format!("{}: {err}", self.lang.tr("status.delete_error"));
                        break;
                    }
                }
            }
        }
        if let (Some(err), true) = (&failed, self.status.is_empty()) {
            self.status = format!(
                "{} {done}/{total}: {err}",
                self.lang.tr("status.delete_error")
            );
        }
        if done > 0 {
            self.reload = true;
            if self.status.is_empty() {
                self.status = if total == 1 {
                    format!("{} {}", self.lang.tr("status.deleted"), batch[0].name)
                } else {
                    format!("{} {done}/{total}", self.lang.tr("status.deleted"))
                };
            }
        }
    }

    /// Reads the file to the end and compares the length with its size.
    fn verify(&mut self, p: &Progress) {
        let Some(e) = self.entry.clone() else { return };
        p.files_total.store(1, Ordering::Relaxed);
        p.total.store(e.size, Ordering::Relaxed);
        match self.verify_entry(&e, p) {
            None => self.status = self.lang.tr("ui.cancelled"),
            Some(ok) => {
                self.status = self.lang.tr(if ok {
                    "status.verify_ok"
                } else {
                    "status.verify_fail"
                })
            }
        }
    }

    /// `verify` for every file of the batch; a failure does not stop the
    /// others, each one has its line in the log.
    fn verify_many(&mut self, p: &Progress) {
        let batch = std::mem::take(&mut self.batch);
        p.files_total.store(batch.len() as u64, Ordering::Relaxed);
        p.total
            .store(batch.iter().map(|e| e.size).sum(), Ordering::Relaxed);
        let mut failed = 0usize;
        for e in &batch {
            match self.verify_entry(e, p) {
                None => {
                    self.status = self.lang.tr("ui.cancelled");
                    return;
                }
                Some(ok) => {
                    if !ok {
                        failed += 1;
                    }
                    p.files_done.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let total = batch.len();
        self.status = if failed == 0 {
            self.say("status.verify_many_ok", &[&total])
        } else {
            self.say("status.verify_many_fail", &[&failed, &total])
        };
    }

    /// Reads one file of the folder on screen to the end, logs its SHA-256
    /// or the failure; `None` when cancelled.
    fn verify_entry(&mut self, e: &Entry, p: &Progress) -> Option<bool> {
        let path = join_path(&self.cwd, &e.name);
        p.set_current(&path);
        use sha2::Digest;
        let mut hash = sha2::Sha256::new();
        let mut buf = vec![0u8; IO_BUF];
        let mut read = 0u64;
        let failed = loop {
            if p.cancelled() {
                return None;
            }
            match self.target.as_fs().read_file(&path, read, &mut buf) {
                Ok(0) => break None,
                Ok(n) => {
                    hash.update(&buf[..n]);
                    read += n as u64;
                    p.done.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(err) => break Some(err),
            }
        };
        let ok = failed.is_none() && read == e.size;
        match failed {
            Some(err) => self.note(LogKind::Err, "ui.log_verify", &[&path, &err]),
            None if ok => {
                self.note(LogKind::Ok, "ui.log_verify_ok", &[&path, &read]);
                let digest: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
                self.log.push((LogKind::Ok, format!("SHA-256: {digest}")));
            }
            None => self.note(LogKind::Err, "ui.log_verify_size", &[&path, &read, &e.size]),
        }
        Some(ok)
    }

    /// Moves every entry of the batch into `folder`, one after another. An
    /// error about one entry is logged and the others go on; an error of the
    /// volume itself stops the rest. What moved stays moved.
    fn move_many(&mut self, folder: &str, p: &Progress) {
        let batch = std::mem::take(&mut self.batch);
        let folder = folder.trim().replace('\\', "/");
        let folder = if folder.starts_with('/') {
            folder
        } else {
            join_path(&self.cwd, &folder)
        };
        let folder = folder.trim_end_matches('/');
        let folder = if folder.is_empty() { "/" } else { folder };
        p.files_total.store(batch.len() as u64, Ordering::Relaxed);
        let (mut done, mut skipped) = (0usize, 0usize);
        let mut failed: Option<String> = None;
        for (k, e) in batch.iter().enumerate() {
            if p.cancelled() {
                self.status = self.lang.tr("ui.cancelled");
                break;
            }
            let from = join_path(&self.cwd, &e.name);
            let to = join_path(folder, &e.name);
            p.set_current(&from);
            let more = k + 1 < batch.len();
            match self.move_one(&from, &to, more) {
                Ok(Moved::Cancelled) => {
                    self.status = self.lang.tr("ui.cancelled");
                    break;
                }
                Ok(Moved::Skipped) => {
                    skipped += 1;
                    p.files_done.fetch_add(1, Ordering::Relaxed);
                    self.note_or(LogKind::Info, "ui.log_skipped", "Skipped: {0}", &[&from]);
                }
                Ok(Moved::Nothing) => {
                    p.files_done.fetch_add(1, Ordering::Relaxed);
                }
                Ok(moved) => {
                    done += 1;
                    p.files_done.fetch_add(1, Ordering::Relaxed);
                    match moved {
                        Moved::Replaced => {
                            self.note_or(LogKind::Ok, "ui.log_replaced", "Replaced: {0}", &[&to]);
                        }
                        Moved::KeptBoth(name) => self.note_or(
                            LogKind::Ok,
                            "ui.log_kept_both",
                            "Moved as {1}: {0}",
                            &[&from, &name],
                        ),
                        _ => self.note(LogKind::Ok, "ui.log_changed", &[&from]),
                    }
                }
                Err(err) => {
                    self.note(LogKind::Err, "ui.log_change", &[&from, &err]);
                    p.files_done.fetch_add(1, Ordering::Relaxed);
                    failed = Some(self.say("ui.log_change", &[&from, &err]));
                    if volume_failed(&err) {
                        self.status = failed.clone().unwrap_or_default();
                        break;
                    }
                }
            }
        }
        if done > 0 || skipped > 0 {
            self.reload = true;
            if self.status.is_empty() {
                self.status = self.say("status.moved_many", &[&done, &batch.len()]);
            }
        }
        if let (Some(msg), true) = (failed, done == 0 && skipped == 0 && self.status.is_empty()) {
            self.status = msg;
        }
    }
}

/// Reads until `buf` is full or the file ends; how many bytes came.
fn read_up_to(file: &mut impl std::io::Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match file.read(&mut buf[got..])? {
            0 => break,
            m => got += m,
        }
    }
    Ok(got)
}

/// Runs a dataset command on a volume that has datasets.
fn dataset_op(
    target: &mut Target,
    f: impl FnOnce(&mut dyn Engine) -> Result<(), FsError>,
) -> Result<(), FsError> {
    match target {
        Target::Other(fs) => f(fs.as_mut()),
        _ => Err(FsError::WriteRefused(
            "this volume has no datasets".into(),
        )),
    }
}

/// `name=value` pairs separated by commas (the properties of a new dataset).
pub fn parse_props(text: &str) -> Result<Vec<(String, String)>, FsError> {
    let mut out = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let Some((n, v)) = part.split_once('=') else {
            return Err(FsError::WriteRefused(format!(
                "zfs: '{part}' is not a name=value property"
            )));
        };
        out.push((n.trim().to_string(), v.trim().to_string()));
    }
    Ok(out)
}
