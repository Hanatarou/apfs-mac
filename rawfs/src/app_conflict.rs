//! What a rename or a move does when the destination name is taken.
//!
//! The window is not here. This module holds the rules, the answer type and
//! the trait the window implements (`ConflictResolver`), plus a headless
//! implementation (`Headless`) for tests, so every rule can be tested
//! without a window.
//!
//! Rules (`move_entry`):
//! - the destination does not exist: a plain `rename`;
//! - the destination is a folder: the caller has already named the
//!   destination inside it (see `inside_if_folder`), nothing is asked;
//! - a file or link with that name exists: the resolver is asked, once per
//!   conflict unless an earlier answer was "do the same for the next
//!   conflicts". `Replace` calls `rename_over`, `KeepBoth` picks a free name
//!   (`name (2).ext`, `name (3).ext`...) and renames, `Skip` leaves the entry
//!   where it is, `Cancel` stops the whole batch (what was done stays done);
//! - never asked, always reported as a refusal: an immutable or append-only
//!   destination, a file over a folder or a folder over a file, a folder over
//!   a folder, a folder moved into itself.
//!
//! With no resolver an existing destination is reported as a refusal
//! ("'x' already exists in /folder"), which is what the strict `rename` of
//! every engine does anyway.

use std::collections::VecDeque;

use crate::fs_core::{Entry, FileSystem, FsError, Result};

/// What the user chose for one conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictAnswer {
    /// The moved entry takes the place of the one that is there.
    Replace,
    /// Both stay: the moved entry gets a free name (`name (2).ext`).
    KeepBoth,
    /// The entry is left where it is; the batch goes on.
    Skip,
    /// Nothing more is moved; what was already moved stays moved.
    Cancel,
}

/// One answer, with the "do the same for the next conflicts" box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    /// The choice.
    pub answer: ConflictAnswer,
    /// Apply `answer` to every later conflict of the same operation
    /// (`Cancel` always ends the operation, whatever this says).
    pub remember: bool,
}

impl Reply {
    /// An answer for this conflict only.
    pub fn once(answer: ConflictAnswer) -> Reply {
        Reply {
            answer,
            remember: false,
        }
    }

    /// An answer for this conflict and the next ones.
    pub fn always(answer: ConflictAnswer) -> Reply {
        Reply {
            answer,
            remember: true,
        }
    }
}

/// What the dialog shows about a conflict.
#[derive(Debug, Clone)]
pub struct Conflict {
    /// The name that is taken (the dialog's "'%s' already exists in %s").
    pub name: String,
    /// The folder where it is taken.
    pub folder: String,
    /// Where the entry comes from.
    pub from: String,
    /// The entry that moves.
    pub source: Entry,
    /// The entry already there.
    pub existing: Entry,
    /// Whether more entries follow in this operation (the dialog shows the
    /// "do the same for the next conflicts" box only then).
    pub more: bool,
    /// The free name "keep both" would give the moved entry.
    pub keep_name: String,
}

/// What the window implements: asks the user about one conflict. It runs on
/// the worker thread, so it blocks until the user has answered.
pub trait ConflictResolver: Send {
    /// The user's answer for `conflict`.
    fn resolve(&mut self, conflict: &Conflict) -> Reply;
}

/// A resolver that answers from a script, for tests and for batch use
/// without a window. When the script runs out it answers `Cancel`.
#[derive(Debug, Default)]
pub struct Headless {
    script: VecDeque<Reply>,
    /// Every conflict that was put to it, as "name in folder".
    pub asked: Vec<String>,
    /// Every conflict in full.
    pub seen: Vec<Conflict>,
}

impl Headless {
    /// Answers `replies` in order.
    pub fn new(replies: impl IntoIterator<Item = Reply>) -> Headless {
        Headless {
            script: replies.into_iter().collect(),
            asked: Vec::new(),
            seen: Vec::new(),
        }
    }

    /// The same answer, once, for the first conflict (with `remember` it
    /// holds for the rest of the operation).
    pub fn answering(answer: ConflictAnswer, remember: bool) -> Headless {
        Headless::new([Reply { answer, remember }])
    }
}

impl ConflictResolver for Headless {
    fn resolve(&mut self, conflict: &Conflict) -> Reply {
        self.asked
            .push(format!("{} in {}", conflict.name, conflict.folder));
        self.seen.push(conflict.clone());
        self.script
            .pop_front()
            .unwrap_or(Reply::once(ConflictAnswer::Cancel))
    }
}

/// Lets a shared resolver (an `Arc<Mutex<..>>` kept by a test) be handed to
/// a task.
impl<T: ConflictResolver + ?Sized> ConflictResolver for std::sync::Arc<std::sync::Mutex<T>> {
    fn resolve(&mut self, conflict: &Conflict) -> Reply {
        self.lock()
            .unwrap_or_else(|e| e.into_inner())
            .resolve(conflict)
    }
}

/// The resolver of one operation and what it remembers.
#[derive(Default)]
pub struct Policy {
    resolver: Option<Box<dyn ConflictResolver>>,
    remembered: Option<ConflictAnswer>,
}

impl Policy {
    /// No resolver: an existing destination is a refusal.
    pub fn none() -> Policy {
        Policy::default()
    }

    /// Asks `resolver` at every conflict.
    pub fn asking(resolver: Box<dyn ConflictResolver>) -> Policy {
        Policy {
            resolver: Some(resolver),
            remembered: None,
        }
    }

    /// The answer for `conflict`: the remembered one, or the resolver's.
    fn decide(&mut self, conflict: &Conflict) -> Option<ConflictAnswer> {
        if let Some(a) = self.remembered {
            return Some(a);
        }
        let reply = self.resolver.as_mut()?.resolve(conflict);
        if reply.remember && reply.answer != ConflictAnswer::Cancel {
            self.remembered = Some(reply.answer);
        }
        Some(reply.answer)
    }
}

/// What one move did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Moved {
    /// Renamed or moved to the free name.
    Done,
    /// Moved over the entry that was there.
    Replaced,
    /// Moved under this other name (the file name, not the path).
    KeptBoth(String),
    /// Left where it is.
    Skipped,
    /// The user cancelled: stop the whole operation.
    Cancelled,
    /// Source and destination are the same name: nothing to do.
    Nothing,
}

/// The volume calls a move needs (so a fake engine can stand in).
pub trait MoveVolume: FileSystem {
    /// Strict rename: refuses an existing destination.
    fn rename(&mut self, from: &str, to: &str) -> Result<()>;
    /// Replacing rename.
    fn rename_over(&mut self, from: &str, to: &str) -> Result<()>;
    /// (immutable, append-only) of an entry.
    fn marks(&self, path: &str) -> Result<(bool, bool)>;
}

impl MoveVolume for crate::fs_ext4::Ext4Fs {
    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        crate::fs_ext4::Ext4Fs::rename(self, from, to)
    }
    fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        crate::fs_ext4::Ext4Fs::rename_over(self, from, to)
    }
    fn marks(&self, path: &str) -> Result<(bool, bool)> {
        self.protection(path)
    }
}

impl MoveVolume for crate::fs_btrfs::BtrfsFs {
    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        crate::fs_btrfs::BtrfsFs::rename(self, from, to)
    }
    fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        crate::fs_btrfs::BtrfsFs::rename_over(self, from, to)
    }
    fn marks(&self, path: &str) -> Result<(bool, bool)> {
        self.protection(path)
    }
}

impl MoveVolume for dyn crate::fs_engine::Engine {
    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        crate::fs_engine::Engine::rename(self, from, to)
    }
    fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
        crate::fs_engine::Engine::rename_over(self, from, to)
    }
    fn marks(&self, path: &str) -> Result<(bool, bool)> {
        self.protection(path)
    }
}

fn refuse(text: impl Into<String>) -> FsError {
    FsError::WriteRefused(text.into())
}

/// `dir` + `/` + `name`.
pub fn join(dir: &str, name: &str) -> String {
    format!("{}/{}", dir.trim_end_matches('/'), name)
}

/// The folder part and the name of an absolute path.
pub fn split(path: &str) -> (String, String) {
    let t = path.trim_end_matches('/');
    match t.rfind('/') {
        Some(0) => ("/".to_string(), t[1..].to_string()),
        Some(i) => (t[..i].to_string(), t[i + 1..].to_string()),
        None => ("/".to_string(), t.to_string()),
    }
}

/// `to` when it is free or not a folder; else the same name inside the
/// folder `to` (the typed destination of a rename that names a folder).
pub fn inside_if_folder(vol: &dyn FileSystem, from: &str, to: &str) -> String {
    match vol.lookup(to) {
        Ok(e) if e.is_dir => join(to, &split(from).1),
        _ => to.to_string(),
    }
}

/// `name (2).ext`, `name (3).ext`... : the first of them for which `taken`
/// is false. The extension is what follows the last dot (a leading dot is
/// part of the name); folders get `name (2)` with no extension handling.
pub fn free_name(
    name: &str,
    is_dir: bool,
    mut taken: impl FnMut(&str) -> Result<bool>,
) -> Result<String> {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 && !is_dir => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    for n in 2..=9999u32 {
        let candidate = format!("{stem} ({n}){ext}");
        if !taken(&candidate)? {
            return Ok(candidate);
        }
    }
    Err(refuse(format!("no free name for '{name}'")))
}

/// Moves `from` to `to` under `policy`. `more` says whether entries follow
/// (for the dialog). `Err` is a refusal or a failure to report; the volume
/// is untouched in that case.
pub fn move_entry<V: MoveVolume + ?Sized>(
    vol: &mut V,
    from: &str,
    to: &str,
    policy: &mut Policy,
    more: bool,
) -> Result<Moved> {
    let from = from.trim_end_matches('/');
    let to = to.trim_end_matches('/');
    if from == to {
        return Ok(Moved::Nothing);
    }
    if to.starts_with(&format!("{from}/")) {
        return Err(refuse("a folder cannot be moved into itself"));
    }
    let existing = match vol.lookup(to) {
        Ok(e) => e,
        // Free (or a path the engine will explain): a plain rename.
        Err(_) => return vol.rename(from, to).map(|()| Moved::Done),
    };
    let source = vol.lookup(from)?;
    let (folder, name) = split(to);
    // The always-refused cases are reported without a question.
    match (source.is_dir, existing.is_dir) {
        (false, true) => return Err(refuse("a file cannot replace a folder")),
        (true, false) => return Err(refuse("a folder cannot replace a file")),
        (true, true) => {
            let empty = vol
                .list(to)?
                .iter()
                .all(|e| e.name == "." || e.name == "..");
            return Err(refuse(if empty {
                format!("'{name}' already exists in {folder}")
            } else {
                "a folder cannot replace a folder that is not empty".to_string()
            }));
        }
        (false, false) => {}
    }
    let d = resolve_conflict(&*vol, from, to, source, existing, policy, more)?;
    match d.answer {
        ConflictAnswer::Replace => vol.rename_over(from, to).map(|()| Moved::Replaced),
        ConflictAnswer::KeepBoth => {
            let chosen = d.free_name(&*vol)?;
            vol.rename(from, &join(&d.folder, &chosen))?;
            Ok(Moved::KeptBoth(chosen))
        }
        ConflictAnswer::Skip => Ok(Moved::Skipped),
        ConflictAnswer::Cancel => Ok(Moved::Cancelled),
    }
}

/// What the policy decided for a name that is taken.
struct Decision {
    answer: ConflictAnswer,
    name: String,
    folder: String,
    is_dir: bool,
}

impl Decision {
    /// A free name next to the taken one, for `KeepBoth`.
    fn free_name<V: MoveVolume + ?Sized>(&self, vol: &V) -> Result<String> {
        free_name(&self.name, self.is_dir, |c| is_taken(vol, &self.folder, c))
    }
}

/// Whether `candidate` is already an entry of `folder`.
fn is_taken<V: MoveVolume + ?Sized>(vol: &V, folder: &str, candidate: &str) -> Result<bool> {
    match vol.lookup(&join(folder, candidate)) {
        Ok(_) => Ok(true),
        Err(FsError::NotFound(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The part of a move and of an import that the two share: a taken name that
/// is marked is refused, the policy is asked about the rest (`source` and
/// `existing` are the two entries; `to` is the taken path).
fn resolve_conflict<V: MoveVolume + ?Sized>(
    vol: &V,
    from: &str,
    to: &str,
    source: Entry,
    existing: Entry,
    policy: &mut Policy,
    more: bool,
) -> Result<Decision> {
    let (folder, name) = split(to);
    let (immutable, append) = vol.marks(to).unwrap_or((false, false));
    if immutable {
        return Err(refuse(format!("'{name}' is marked immutable")));
    }
    if append {
        return Err(refuse(format!("'{name}' is marked append-only")));
    }
    let is_dir = source.is_dir;
    let keep_name = free_name(&name, is_dir, |c| is_taken(vol, &folder, c)).unwrap_or_default();
    let conflict = Conflict {
        keep_name,
        name: name.clone(),
        folder: folder.clone(),
        from: from.to_string(),
        source,
        existing,
        more,
    };
    let Some(answer) = policy.decide(&conflict) else {
        return Err(refuse(format!("'{name}' already exists in {folder}")));
    };
    Ok(Decision {
        answer,
        name,
        folder,
        is_dir,
    })
}

/// Where an imported host file goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Landing {
    /// Write the file at `path`; `replaced` when it takes the place of an
    /// entry that was there, `kept_both` when `path` is the free name.
    Write {
        /// Final path of the file in the volume.
        path: String,
        /// It takes the place of an entry that was there.
        replaced: bool,
        /// `path` is the free name chosen next to the taken one.
        kept_both: bool,
    },
    /// Leave the file out; the import goes on.
    Skipped,
    /// The user cancelled: stop the whole import.
    Cancelled,
}

/// Decides where the host file `from` is written as `to` under `policy`,
/// with the same rules and the same dialog as a move (`move_entry`):
/// - the name is free: written there;
/// - a folder is there: refused (a file never replaces a folder);
/// - an immutable or append-only entry is there: refused without asking;
/// - a file or link is there: the resolver is asked. `Replace` writes over
///   it, `KeepBoth` writes under a free name (`name (2).ext`), `Skip` leaves
///   the file out, `Cancel` stops the import.
/// With no resolver a taken name is a refusal. `source` describes the host
/// file for the dialog. `Err` leaves the volume untouched.
pub fn place_import<V: MoveVolume + ?Sized>(
    vol: &V,
    from: &str,
    source: Entry,
    to: &str,
    policy: &mut Policy,
    more: bool,
) -> Result<Landing> {
    let to = to.trim_end_matches('/');
    let existing = match vol.lookup(to) {
        Ok(e) => e,
        Err(_) => {
            return Ok(Landing::Write {
                path: to.to_string(),
                replaced: false,
                kept_both: false,
            });
        }
    };
    if existing.is_dir {
        return Err(refuse("a file cannot replace a folder"));
    }
    let d = resolve_conflict(vol, from, to, source, existing, policy, more)?;
    match d.answer {
        ConflictAnswer::Replace => Ok(Landing::Write {
            path: to.to_string(),
            replaced: true,
            kept_both: false,
        }),
        ConflictAnswer::KeepBoth => {
            let chosen = d.free_name(vol)?;
            Ok(Landing::Write {
                path: join(&d.folder, &chosen),
                replaced: false,
                kept_both: true,
            })
        }
        ConflictAnswer::Skip => Ok(Landing::Skipped),
        ConflictAnswer::Cancel => Ok(Landing::Cancelled),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_core::FsInfo;
    use std::collections::BTreeMap;

    /// A volume in memory: path -> (is_dir, marks).
    #[derive(Default)]
    struct Fake {
        nodes: BTreeMap<String, (bool, (bool, bool))>,
        calls: Vec<String>,
    }

    impl Fake {
        fn with(files: &[&str], dirs: &[&str]) -> Fake {
            let mut f = Fake::default();
            f.nodes.insert("/".into(), (true, (false, false)));
            for d in dirs {
                f.nodes.insert((*d).into(), (true, (false, false)));
            }
            for p in files {
                f.nodes.insert((*p).into(), (false, (false, false)));
            }
            f
        }
        fn entry(path: &str, is_dir: bool) -> Entry {
            Entry {
                name: split(path).1,
                inode: 1,
                is_dir,
                is_symlink: false,
                size: 1,
                mode: 0o644,
                marks: 0,
            }
        }
    }

    impl FileSystem for Fake {
        fn info(&self) -> FsInfo {
            unimplemented!()
        }
        fn lookup(&self, path: &str) -> Result<Entry> {
            let p = if path == "/" {
                path
            } else {
                path.trim_end_matches('/')
            };
            self.nodes
                .get(p)
                .map(|n| Fake::entry(p, n.0))
                .ok_or_else(|| FsError::NotFound(p.into()))
        }
        fn list(&self, path: &str) -> Result<Vec<Entry>> {
            let prefix = format!("{}/", path.trim_end_matches('/'));
            Ok(self
                .nodes
                .iter()
                .filter(|(p, _)| p.starts_with(&prefix) && !p[prefix.len()..].contains('/'))
                .map(|(p, n)| Fake::entry(p, n.0))
                .collect())
        }
        fn read_file(&self, _: &str, _: u64, _: &mut [u8]) -> Result<usize> {
            Ok(0)
        }
        fn read_file_all(&self, _: &str, _: u64) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }
    }

    impl MoveVolume for Fake {
        fn rename(&mut self, from: &str, to: &str) -> Result<()> {
            self.calls.push(format!("rename {from} {to}"));
            if self.nodes.contains_key(to) {
                return Err(refuse(format!("'{}' already exists", split(to).1)));
            }
            let n = self
                .nodes
                .remove(from)
                .ok_or_else(|| FsError::NotFound(from.into()))?;
            self.nodes.insert(to.into(), n);
            Ok(())
        }
        fn rename_over(&mut self, from: &str, to: &str) -> Result<()> {
            self.calls.push(format!("over {from} {to}"));
            let n = self
                .nodes
                .remove(from)
                .ok_or_else(|| FsError::NotFound(from.into()))?;
            self.nodes.insert(to.into(), n);
            Ok(())
        }
        fn marks(&self, path: &str) -> Result<(bool, bool)> {
            self.nodes
                .get(path)
                .map(|n| n.1)
                .ok_or_else(|| FsError::NotFound(path.into()))
        }
    }

    fn ask(answer: ConflictAnswer, remember: bool) -> Policy {
        Policy::asking(Box::new(Headless::answering(answer, remember)))
    }

    #[test]
    fn names_are_split_and_made_free() {
        assert_eq!(split("/a/b.txt"), ("/a".into(), "b.txt".into()));
        assert_eq!(split("/b.txt"), ("/".into(), "b.txt".into()));
        assert_eq!(join("/", "x"), "/x");
        assert_eq!(join("/a/", "x"), "/a/x");
        let none = |_: &str| Ok(false);
        assert_eq!(free_name("a.txt", false, none).unwrap(), "a (2).txt");
        assert_eq!(free_name("a.tar.gz", false, none).unwrap(), "a.tar (2).gz");
        assert_eq!(free_name(".bashrc", false, none).unwrap(), ".bashrc (2)");
        assert_eq!(free_name("noext", false, none).unwrap(), "noext (2)");
        assert_eq!(free_name("v1.2", true, none).unwrap(), "v1.2 (2)");
        let busy = |c: &str| Ok(c == "a (2).txt" || c == "a (3).txt");
        assert_eq!(free_name("a.txt", false, busy).unwrap(), "a (4).txt");
        assert!(free_name("a", false, |_| Ok(true)).is_err());
        assert!(free_name("a", false, |_| Err(refuse("io"))).is_err());
    }

    #[test]
    fn a_free_name_is_a_plain_rename() {
        let mut v = Fake::with(&["/a"], &[]);
        let mut p = Policy::none();
        assert_eq!(
            move_entry(&mut v, "/a", "/b", &mut p, false).unwrap(),
            Moved::Done
        );
        assert_eq!(v.calls, ["rename /a /b"]);
    }

    #[test]
    fn same_name_does_nothing_and_a_folder_cannot_enter_itself() {
        let mut v = Fake::with(&[], &["/d"]);
        let mut p = Policy::none();
        assert_eq!(
            move_entry(&mut v, "/d", "/d", &mut p, false).unwrap(),
            Moved::Nothing
        );
        assert_eq!(
            move_entry(&mut v, "/d/", "/d", &mut p, false).unwrap(),
            Moved::Nothing
        );
        let e = move_entry(&mut v, "/d", "/d/x", &mut p, false).unwrap_err();
        assert!(e.to_string().contains("into itself"), "{e}");
        assert!(v.calls.is_empty());
    }

    #[test]
    fn every_answer_does_what_it_says() {
        use ConflictAnswer::*;
        let run = |a: ConflictAnswer| {
            let mut v = Fake::with(&["/a.txt", "/d/a.txt", "/d/a (2).txt"], &["/d"]);
            let r = move_entry(&mut v, "/a.txt", "/d/a.txt", &mut ask(a, false), false);
            (r, v)
        };
        let (r, v) = run(Replace);
        assert_eq!(r.unwrap(), Moved::Replaced);
        assert_eq!(v.calls, ["over /a.txt /d/a.txt"]);
        assert!(!v.nodes.contains_key("/a.txt"));

        let (r, v) = run(KeepBoth);
        assert_eq!(r.unwrap(), Moved::KeptBoth("a (3).txt".into()));
        assert_eq!(v.calls, ["rename /a.txt /d/a (3).txt"]);
        assert!(v.nodes.contains_key("/d/a.txt") && v.nodes.contains_key("/d/a (3).txt"));

        let (r, v) = run(Skip);
        assert_eq!(r.unwrap(), Moved::Skipped);
        assert!(v.calls.is_empty() && v.nodes.contains_key("/a.txt"));

        let (r, v) = run(Cancel);
        assert_eq!(r.unwrap(), Moved::Cancelled);
        assert!(v.calls.is_empty());
    }

    #[test]
    fn the_dialog_gets_what_it_shows() {
        let mut v = Fake::with(&["/a.txt", "/d/a.txt"], &["/d"]);
        let h = std::sync::Arc::new(std::sync::Mutex::new(Headless::answering(
            ConflictAnswer::Skip,
            false,
        )));
        let mut p = Policy::asking(Box::new(h.clone()));
        move_entry(&mut v, "/a.txt", "/d/a.txt", &mut p, true).unwrap();
        let h = h.lock().unwrap();
        assert_eq!(h.asked, ["a.txt in /d"]);
        assert_eq!(h.seen[0].from, "/a.txt");
        assert!(h.seen[0].more);
    }

    #[test]
    fn do_the_same_for_the_next_conflicts_asks_once() {
        let mut v = Fake::with(&["/a", "/b", "/c", "/d/a", "/d/b", "/d/c"], &["/d"]);
        let mut p = ask(ConflictAnswer::Replace, true);
        for n in ["a", "b", "c"] {
            let r = move_entry(&mut v, &format!("/{n}"), &format!("/d/{n}"), &mut p, true);
            assert_eq!(r.unwrap(), Moved::Replaced, "{n}");
        }
        // The script had one answer: asking again would have cancelled.
        assert_eq!(v.calls.len(), 3);
        // Without the box each conflict is asked again.
        let mut v = Fake::with(&["/a", "/b", "/d/a", "/d/b"], &["/d"]);
        let mut p = Policy::asking(Box::new(Headless::new([
            Reply::once(ConflictAnswer::Skip),
            Reply::once(ConflictAnswer::Replace),
        ])));
        assert_eq!(
            move_entry(&mut v, "/a", "/d/a", &mut p, true).unwrap(),
            Moved::Skipped
        );
        assert_eq!(
            move_entry(&mut v, "/b", "/d/b", &mut p, false).unwrap(),
            Moved::Replaced
        );
        // Cancel is never remembered into an answer that moves things.
        let mut p = ask(ConflictAnswer::Cancel, true);
        let mut v = Fake::with(&["/a", "/d/a"], &["/d"]);
        assert_eq!(
            move_entry(&mut v, "/a", "/d/a", &mut p, true).unwrap(),
            Moved::Cancelled
        );
        assert!(v.calls.is_empty());
    }

    #[test]
    fn the_always_refused_cases_are_never_asked() {
        let h = std::sync::Arc::new(std::sync::Mutex::new(Headless::new([])));
        let refuse_text = |v: &mut Fake, from: &str, to: &str| {
            let mut p = Policy::asking(Box::new(h.clone()));
            move_entry(v, from, to, &mut p, true)
                .unwrap_err()
                .to_string()
        };
        let mut v = Fake::with(
            &["/f", "/d/full/x", "/imm", "/app", "/g"],
            &["/d", "/d/full", "/e1", "/e2"],
        );
        v.nodes.insert("/imm".into(), (false, (true, false)));
        v.nodes.insert("/app".into(), (false, (false, true)));
        assert!(refuse_text(&mut v, "/f", "/d").contains("file cannot replace a folder"));
        assert!(refuse_text(&mut v, "/e1", "/g").contains("folder cannot replace a file"));
        assert!(refuse_text(&mut v, "/e1", "/d/full").contains("not empty"));
        assert!(refuse_text(&mut v, "/e1", "/e2").contains("already exists"));
        assert!(refuse_text(&mut v, "/f", "/imm").contains("immutable"));
        assert!(refuse_text(&mut v, "/f", "/app").contains("append-only"));
        assert!(refuse_text(&mut v, "/d", "/d/full/z").contains("into itself"));
        assert!(h.lock().unwrap().asked.is_empty(), "no question was asked");
        assert!(v.calls.is_empty(), "nothing was changed");
    }

    #[test]
    fn without_a_resolver_the_conflict_is_a_refusal() {
        let mut v = Fake::with(&["/a", "/d/a"], &["/d"]);
        let e = move_entry(&mut v, "/a", "/d/a", &mut Policy::none(), false).unwrap_err();
        assert!(e.to_string().contains("'a' already exists in /d"), "{e}");
        assert!(v.calls.is_empty());
    }

    #[test]
    fn a_typed_folder_receives_the_entry() {
        let v = Fake::with(&["/a.txt", "/d/x"], &["/d"]);
        assert_eq!(inside_if_folder(&v, "/a.txt", "/d"), "/d/a.txt");
        assert_eq!(inside_if_folder(&v, "/a.txt", "/d/"), "/d/a.txt");
        assert_eq!(inside_if_folder(&v, "/a.txt", "/new"), "/new");
        assert_eq!(inside_if_folder(&v, "/a.txt", "/d/x"), "/d/x");
        assert_eq!(inside_if_folder(&v, "/d/x", "/"), "/x");
    }

    fn host() -> Entry {
        Fake::entry("/host.txt", false)
    }

    #[test]
    fn import_free_name_writes_in_place() {
        let v = Fake::with(&[], &[]);
        let mut p = Policy::none();
        let l = place_import(&v, "C:/h/a.txt", host(), "/a.txt", &mut p, false).unwrap();
        assert_eq!(
            l,
            Landing::Write {
                path: "/a.txt".into(),
                replaced: false,
                kept_both: false
            }
        );
    }

    #[test]
    fn import_taken_name_follows_the_answer() {
        let v = Fake::with(&["/a.txt", "/a (2).txt"], &[]);
        let go = |a| {
            let mut p = ask(a, false);
            place_import(&v, "C:/h/a.txt", host(), "/a.txt", &mut p, false).unwrap()
        };
        assert_eq!(
            go(ConflictAnswer::Replace),
            Landing::Write {
                path: "/a.txt".into(),
                replaced: true,
                kept_both: false
            }
        );
        assert_eq!(
            go(ConflictAnswer::KeepBoth),
            Landing::Write {
                path: "/a (3).txt".into(),
                replaced: false,
                kept_both: true
            }
        );
        assert_eq!(go(ConflictAnswer::Skip), Landing::Skipped);
        assert_eq!(go(ConflictAnswer::Cancel), Landing::Cancelled);
    }

    #[test]
    fn import_without_resolver_refuses_and_remember_sticks() {
        let v = Fake::with(&["/a.txt", "/b.txt"], &[]);
        let mut none = Policy::none();
        assert!(place_import(&v, "h", host(), "/a.txt", &mut none, false).is_err());
        let mut p = ask(ConflictAnswer::Skip, true);
        assert_eq!(
            place_import(&v, "h", host(), "/a.txt", &mut p, true).unwrap(),
            Landing::Skipped
        );
        assert_eq!(
            place_import(&v, "h", host(), "/b.txt", &mut p, true).unwrap(),
            Landing::Skipped
        );
    }

    #[test]
    fn import_never_replaces_a_folder() {
        let v = Fake::with(&[], &["/d"]);
        let mut p = ask(ConflictAnswer::Replace, false);
        let e = place_import(&v, "h", host(), "/d", &mut p, false).unwrap_err();
        assert!(e.to_string().contains("folder"), "{e}");
    }
}
