//! Application state and actions.
//!
//! `App` owns the settings, localization, the open volume (`Target`) and all
//! state. Actions (open/refresh/extract/import/delete/...) are plain methods
//! so any front end drives exactly the same code; the Windows GUI (bin crate)
//! calls them from its window process and polls for results.

use crate::disk::DEVICE_WRITTEN;
use crate::disk::{FileSource, gpt::Partition, probe};
use crate::fs_btrfs::BtrfsFs;
use crate::fs_core::{Entry, FileSystem, FsError, FsInfo, Result as FsResult, human_bytes};
use crate::fs_engine::Engine;
use crate::fs_ext4::{Ext4Fs, OpenOptions as Ext4OpenOptions};
use crate::lang::Lang;
use crate::settings::Settings;
use crate::theme::ThemeChoice;
use std::collections::HashSet;
use std::sync::Mutex;

/// What a rename or move does when the name is taken (the window plugs a
/// dialog into `conflict::ConflictResolver`).
#[path = "app_conflict.rs"]
pub mod conflict;
use conflict::{Moved, Policy};
#[path = "app_imaging.rs"]
mod imaging_glue;
pub use imaging_glue::ImageChoice;
#[path = "app_members.rs"]
mod members;
use members::*;
#[path = "app_lvm.rs"]
mod lvm;
#[path = "app_md.rs"]
mod md;

/// How much of a file's start decides whether it is text.
const PREVIEW_TEXT_SCAN: usize = 4096;
/// Bytes of a binary file shown as hexadecimal in the preview.
const PREVIEW_HEX_BYTES: usize = 256;
/// Characters of text the preview keeps.
const PREVIEW_TEXT_CHARS: usize = 8000;
/// The kind of a volume, by what the program decides with it (the name the
/// probe gave is the rest).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum VolumeKind {
    Luks,
    Btrfs,
    Zfs,
    Xfs,
    F2fs,
    Hfsplus,
    Other,
}

impl VolumeKind {
    fn of(kind: Option<&str>) -> VolumeKind {
        match kind {
            Some("luks") => VolumeKind::Luks,
            Some("btrfs") => VolumeKind::Btrfs,
            Some("zfs") => VolumeKind::Zfs,
            Some("xfs") => VolumeKind::Xfs,
            Some("f2fs") => VolumeKind::F2fs,
            Some("hfsplus") => VolumeKind::Hfsplus,
            _ => VolumeKind::Other,
        }
    }

    /// A kind whose companion devices are searched for (pools and logs).
    fn spans(self) -> bool {
        matches!(self, VolumeKind::Zfs | VolumeKind::Xfs | VolumeKind::F2fs | VolumeKind::Hfsplus)
    }
}

/// Which volume is open: the source, where it starts, the part of it, its
/// kind and whether it is btrfs. The same volume gives the same text.
struct VolumeId<'a> {
    path: &'a str,
    base: u64,
    partition: usize,
    kind: &'a str,
    btrfs: bool,
}

impl std::fmt::Display for VolumeId<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}|{}|{}|{}|{}",
            self.path, self.base, self.partition, self.kind, self.btrfs
        )
    }
}

/// Entries the operation log keeps.
const LOG_CAP: usize = 500;
/// Largest key file for a LUKS container.
const KEY_FILE_CAP: usize = 8 << 20;
/// Buffer of the copies, comparisons and checksums that stream a file.
const IO_BUF: usize = 1 << 20;
#[path = "app_extract.rs"]
mod extract;
pub use extract::*;
#[path = "app_task.rs"]
mod task;
pub use task::*;
#[path = "app_undel.rs"]
mod undel;
pub use undel::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Which filesystem engine is currently open.
pub enum Target {
    /// ext2/3/4 volume (reader and writer).
    Ext4(Box<Ext4Fs>),
    /// btrfs volume (reader and writer).
    Btrfs(Box<BtrfsFs>),
    /// XFS, F2FS, HFS+, UFS, APFS or ZFS volume (see `fs_engine`).
    Other(Box<dyn Engine>),
    /// The engine is lent to a running `Task`; only what it was is known.
    Away(Box<Away>),
}

/// What stays on screen while the engine is lent out.
pub struct Away {
    info: FsInfo,
    writable: bool,
    kind: &'static str,
    /// What the user must unlock before the volume can be read (LUKS).
    locked: Vec<crate::fs_core::LockedPart>,
}

impl FileSystem for Away {
    fn info(&self) -> FsInfo {
        self.info.clone()
    }
    fn lookup(&self, path: &str) -> FsResult<Entry> {
        Err(FsError::NotFound(path.to_string()))
    }
    fn list(&self, path: &str) -> FsResult<Vec<Entry>> {
        Err(FsError::NotFound(path.to_string()))
    }
    fn read_file(&self, path: &str, _offset: u64, _buf: &mut [u8]) -> FsResult<usize> {
        Err(FsError::NotFound(path.to_string()))
    }
    fn read_file_all(&self, path: &str, _limit: u64) -> FsResult<Vec<u8>> {
        Err(FsError::NotFound(path.to_string()))
    }
}

impl Target {
    /// Read interface (both engines implement `FileSystem`).
    pub fn as_fs(&self) -> &dyn FileSystem {
        match self {
            Target::Ext4(f) => f.as_ref(),
            Target::Btrfs(f) => f.as_ref(),
            Target::Other(f) => f.as_ref(),
            Target::Away(a) => a.as_ref(),
        }
    }

    /// Volume metadata for the info panel.
    pub fn info(&self) -> FsInfo {
        match self {
            Target::Ext4(f) => f.info(),
            Target::Btrfs(f) => f.info(),
            Target::Other(f) => f.info(),
            Target::Away(a) => a.info.clone(),
        }
    }

    /// Every reason the volume cannot be written (empty when it can).
    pub fn write_blockers(&self) -> Vec<crate::fs_engine::WriteBlock> {
        match self {
            Target::Ext4(f) => f.write_blockers(),
            Target::Btrfs(f) => f.write_blockers(),
            Target::Other(f) => f.write_blockers(),
            Target::Away(_) => Vec::new(),
        }
    }

    /// Whether the engine accepts writes.
    pub fn writable(&self) -> bool {
        match self {
            Target::Ext4(f) => f.writable(),
            Target::Btrfs(f) => f.writable(),
            Target::Other(f) => f.writable(),
            Target::Away(a) => a.writable,
        }
    }

    /// The encrypted parts that are still locked.
    pub fn locked(&self) -> Vec<crate::fs_core::LockedPart> {
        match self {
            Target::Ext4(f) => FileSystem::locked(f.as_ref()),
            Target::Btrfs(f) => FileSystem::locked(f.as_ref()),
            Target::Other(f) => FileSystem::locked(f.as_ref()),
            Target::Away(a) => a.locked.clone(),
        }
    }

    /// Unlocks one part with the secret the user typed.
    pub fn unlock(&mut self, part: &str, secret: &str) -> FsResult<()> {
        match self {
            Target::Ext4(f) => FileSystem::unlock(f.as_mut(), part, secret),
            Target::Btrfs(f) => FileSystem::unlock(f.as_mut(), part, secret),
            Target::Other(f) => FileSystem::unlock(f.as_mut(), part, secret),
            Target::Away(_) => Err(FsError::NotFound(part.to_string())),
        }
    }

    /// Engine name shown in the status bar.
    pub fn kind(&self) -> &'static str {
        match self {
            Target::Ext4(f) => f.kind_name(),
            Target::Btrfs(_) => "btrfs",
            Target::Other(f) => f.kind_name(),
            Target::Away(a) => a.kind,
        }
    }
}

impl FileSystem for Target {
    fn info(&self) -> FsInfo {
        self.as_fs().info()
    }
    fn lookup(&self, path: &str) -> FsResult<Entry> {
        self.as_fs().lookup(path)
    }
    fn list(&self, path: &str) -> FsResult<Vec<Entry>> {
        self.as_fs().list(path)
    }
    fn read_file(&self, path: &str, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
        self.as_fs().read_file(path, offset, buf)
    }
    fn read_file_all(&self, path: &str, limit: u64) -> FsResult<Vec<u8>> {
        self.as_fs().read_file_all(path, limit)
    }
}

/// One entry of the volume selector: a Linux partition found on a disk, or
/// the disk itself when nothing could be read from it.
#[derive(Debug, Clone)]
pub struct Volume {
    /// Path handed to `FileSource::open`.
    pub path: String,
    /// 1-based partition index (0 = automatic / whole disk).
    pub partition: usize,
    /// Short disk name.
    pub disk: String,
    /// Partition name from the GPT, or empty.
    pub name: String,
    /// Filesystem detected by signature (needs read access to the disk).
    pub fs: Option<String>,
    /// Size in bytes, when known.
    pub size: Option<u64>,
    /// Removable medium.
    pub removable: bool,
    /// The disk could be read (false usually means: not Administrator).
    pub readable: bool,
    /// Make and model of the disk, or empty.
    pub model: String,
    /// A volume Windows has a drive letter for (not openable here): `name`
    /// holds the letter and label, `win_fs` the filesystem Windows reports.
    pub windows: bool,
    /// Filesystem name Windows reports for a Windows volume (`NTFS`), or empty.
    pub win_fs: String,
}

/// The master key of an unlocked LUKS container and where the container is.
#[derive(Clone)]
pub struct LuksKey {
    /// Source path of the container.
    pub path: String,
    /// Offset of the container inside the source.
    pub base: u64,
    mk: crate::crypto::Secret,
    /// The passphrase that unlocked it, to unlock the other members of a
    /// multi-device volume whose devices are each a LUKS container.
    pass: crate::crypto::Secret,
    /// The other containers that open with the same passphrase (found when a
    /// btrfs volume or ZFS pool of several devices is opened).
    siblings: Vec<LuksKey>,
    /// Whether the siblings were looked for.
    scanned: bool,
}

impl LuksKey {
    /// The key of the container at `path` (this one or a sibling).
    fn for_path(&self, path: &str) -> Option<&LuksKey> {
        if self.path == path {
            return Some(self);
        }
        self.siblings.iter().find(|k| k.path == path)
    }

    /// Looks, once, for the other containers (files and disks beside this
    /// one) that open with the same passphrase.
    fn find_siblings(&mut self) {
        if self.scanned {
            return;
        }
        self.scanned = true;
        for cand in companion_candidates(&self.path) {
            if cand == self.path || self.siblings.iter().any(|k| k.path == cand) {
                continue;
            }
            let Ok(src) = FileSource::open(&cand) else { continue };
            let Ok(h) = crate::fs_luks::Header::read(&src, 0) else { continue };
            if let Ok(Some(mk)) = h.master_key(&src, 0, self.pass.as_bytes()) {
                self.siblings.push(LuksKey {
                    path: cand,
                    base: 0,
                    mk,
                    pass: self.pass.clone(),
                    siblings: Vec::new(),
                    scanned: true,
                });
            }
        }
    }
}

impl std::fmt::Debug for LuksKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LuksKey({}@{})", self.path, self.base)
    }
}

/// Opens `path` (read-write when `rw`), through the LUKS container when the
/// volume is inside one.
fn open_volume_source(
    path: &str,
    rw: bool,
    luks: &Option<LuksKey>,
) -> std::io::Result<Box<dyn crate::disk::DiskSource>> {
    let src: Box<dyn crate::disk::DiskSource> = match lvm::open_source(path, rw, luks) {
        Some(r) => r?,
        None => md::open_raw(path, rw)?,
    };
    let fail = |e: FsError| std::io::Error::other(e.to_string());
    match luks.as_ref().and_then(|k| k.for_path(path)) {
        None => Ok(src),
        Some(k) => {
            let h = crate::fs_luks::Header::read(&*src, k.base).map_err(fail)?;
            Ok(Box::new(h.open(src, k.base, k.mk.as_bytes()).map_err(fail)?))
        }
    }
}

/// What the volume information window shows: label/value rows, the feature
/// names and the mode with the reason it is read-only.
#[derive(Debug, Clone, Default)]
pub struct VolumeInfoView {
    /// (label, value) rows, in display order.
    pub rows: Vec<(String, String)>,
    /// Features the volume declares and this version knows.
    pub features: Vec<String>,
    /// Feature bits declared but unknown to this version.
    pub unknown_features: Vec<String>,
    /// Whether writes are allowed right now.
    pub writable: bool,
    /// Why the volume is read-only now, apart from what blocks it (the Write
    /// switch is off).
    pub reason: Option<String>,
    /// The rows (by index) that prevent writing: drawn in red.
    pub red_rows: Vec<usize>,
    /// The features (of `features` or `unknown_features`) that prevent writing:
    /// drawn in red.
    pub blocking_features: Vec<String>,
}

impl VolumeInfoView {
    /// Whether anything is drawn in red (something prevents writing).
    pub fn has_red(&self) -> bool {
        !self.red_rows.is_empty() || !self.blocking_features.is_empty()
    }

    /// The plain text copied to the clipboard.
    pub fn to_text(&self, mode: &str, features: &str) -> String {
        let mut out = String::new();
        for (k, v) in &self.rows {
            out.push_str(&format!("{k}: {v}\n"));
        }
        out.push_str(&format!("{mode}\n"));
        if let Some(r) = &self.reason {
            out.push_str(&format!("{r}\n"));
        }
        if !self.features.is_empty() || !self.unknown_features.is_empty() {
            let all: Vec<&str> = self.features.iter().chain(&self.unknown_features).map(String::as_str).collect();
            out.push_str(&format!("{features}: {}\n", all.join(", ")));
        }

        out
    }
}

/// What `finish_open` needs to record an opened volume.
struct Opening<'a> {
    target: Target,
    /// Kind, label and UUID as the log shows them.
    shown: (String, String, String),
    writable: bool,
    /// Devices of a multi-device volume (btrfs, ZFS pool).
    devices: Option<usize>,
    path: &'a str,
    base: u64,
    btrfs: bool,
    kind: String,
    members: Vec<(String, u64)>,
}

/// Where the open volume came from (enough to open it a second time).
#[derive(Debug, Clone)]
pub struct OpenedVolume {
    /// Set when the volume is inside an unlocked LUKS container (`base` is
    /// then the offset inside the decrypted payload, 0).
    pub luks: Option<LuksKey>,
    /// Source path.
    pub path: String,
    /// Offset of the volume inside the source.
    pub base: u64,
    /// Selected partition (0 = automatic).
    pub partition: usize,
    /// btrfs (otherwise ext2/3/4 or `kind`).
    pub btrfs: bool,
    /// Kind name of an engine of `fs_engine` (empty for ext2/3/4 and btrfs).
    pub kind: String,
    /// Every device of a btrfs volume or of a ZFS pool that spans several:
    /// (path, offset). For an ext2/3/4 volume with an external journal
    /// (`kind` empty, not btrfs) it holds that journal alone.
    pub members: Vec<(String, u64)>,
    /// The secrets typed for the locked parts of this volume, so that a second
    /// handle (preview, extraction) can unlock them too.
    pub keys: KeyRing,
}

impl OpenedVolume {
    /// The external journal of an ext2/3/4 volume: its only member (the
    /// other kinds keep their devices in `members` for what they span).
    pub fn journal(&self) -> Option<&(String, u64)> {
        if self.btrfs || !self.kind.is_empty() {
            return None;
        }
        self.members.first()
    }
}

/// Secrets typed for the locked parts of a volume: (part id, secret). They
/// live only in memory, are never printed (`Debug` hides them) and are
/// overwritten when dropped.
#[derive(Default, Clone)]
pub struct KeyRing(Vec<(String, String)>);

impl KeyRing {
    /// Remembers the secret that unlocked `part`.
    pub fn add(&mut self, part: &str, secret: &str) {
        // An entry that is replaced is wiped, not just dropped.
        let mut i = 0;
        while i < self.0.len() {
            if self.0[i].0 == part {
                let (_, old) = self.0.remove(i);
                wipe_string(old);
            } else {
                i += 1;
            }
        }
        self.0.push((part.to_string(), secret.to_string()));
    }

    /// Every (part id, secret) kept.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(p, s)| (p.as_str(), s.as_str()))
    }

    /// Whether nothing is kept.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyRing({} hidden)", self.0.len())
    }
}

impl Drop for KeyRing {
    fn drop(&mut self) {
        for (_, secret) in self.0.drain(..) {
            wipe_string(secret);
        }
    }
}

/// Overwrites the bytes of `s` (all of its capacity in use) with zeros, in a
/// way the optimizer may not drop, then frees it.
pub fn wipe_string(s: String) {
    let mut b = s.into_bytes();
    let cap = b.capacity();
    b.resize(cap, 1);
    crate::crypto::wipe(&mut b);
}

/// A preview to be read away from the application state.
pub struct PreviewPlan {
    vol: OpenedVolume,
    allow_dirty: bool,
    idx: usize,
    path: String,
    entry: Entry,
    lang: Lang,
}

/// What the preview panel shows.
pub struct PreviewContent {
    text: String,
    is_text: bool,
    /// A message about the entry rather than its content.
    note: bool,
}

/// Linux metadata of one entry.
#[derive(Debug, Clone)]
pub struct Metadata {
    /// Permission bits.
    pub mode: u16,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Marked immutable.
    pub immutable: bool,
    /// Marked append-only.
    pub append: bool,
    /// Extended attributes.
    pub attributes: Vec<(String, Vec<u8>)>,
    /// What the format has of all that.
    pub caps: crate::fs_engine::PropCaps,
}

/// Reads a planned preview on its own handle.
pub fn load_preview(plan: &PreviewPlan) -> PreviewContent {
    match open_reader(&plan.vol, plan.allow_dirty) {
        Ok(t) => render_preview(t.as_fs(), &plan.lang, &plan.path, &plan.entry),
        Err(e) => preview_error(&plan.lang, &e),
    }
}

fn preview_error(lang: &Lang, err: &FsError) -> PreviewContent {
    let why = lang.shown(&err.to_string());
    PreviewContent {
        text: format!("{}: {why}", lang.tr("preview.read_error")),
        is_text: true,
        note: true,
    }
}

fn render_preview(fs: &dyn FileSystem, lang: &Lang, path: &str, e: &Entry) -> PreviewContent {
    if e.is_dir || e.is_symlink {
        return PreviewContent {
            text: lang.tr(if e.is_dir {
                "preview.directory"
            } else {
                "preview.symlink"
            }),
            is_text: true,
            note: true,
        };
    }
    // Only the beginning is read, whatever the size of the file.
    const CAP: u64 = 64 * 1024;
    let mut data = vec![0u8; e.size.min(CAP) as usize];
    let mut got = 0;
    while got < data.len() {
        match fs.read_file(path, got as u64, &mut data[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(err) => return preview_error(lang, &err),
        }
    }
    data.truncate(got);
    let is_text = data
        .iter()
        .take(PREVIEW_TEXT_SCAN)
        .all(|&b| b == 9 || b == 10 || b == 13 || (32..=126).contains(&b) || b >= 128);
    let mut text = if is_text {
        String::from_utf8_lossy(&data).into_owned()
    } else {
        let mut s = format!("{}\n", lang.tr("ui.pv_binary"));
        for (i, b) in data.iter().take(PREVIEW_HEX_BYTES).enumerate() {
            if i % 16 == 0 {
                s.push_str(&format!("\n{i:06x}  "));
            }
            s.push_str(&format!("{b:02x} "));
        }
        s
    };
    if text.chars().count() > PREVIEW_TEXT_CHARS {
        text = text.chars().take(PREVIEW_TEXT_CHARS).collect();
        text.push_str(&format!("\n\n{}", lang.tr("ui.pv_truncated")));
    }
    if e.size > CAP {
        text.push_str(&format!(
            "\n{}",
            fill(lang, "ui.pv_showing", &[&CAP, &e.size])
        ));
    }
    PreviewContent {
        text,
        is_text,
        note: false,
    }
}

/// Everything an extraction needs, detached from the application state.
pub struct ExtractPlan {
    vol: OpenedVolume,
    allow_dirty: bool,
    src: String,
    entry: Entry,
    /// Host path of the extracted file or folder.
    pub dest: String,
}

/// Shared progress of a running operation.
#[derive(Default)]
pub struct Progress {
    /// Bytes of the finished work.
    pub done: AtomicU64,
    /// Bytes of the whole work (0 while unknown).
    pub total: AtomicU64,
    /// Files finished.
    pub files_done: AtomicU64,
    /// Files to handle (0 while unknown).
    pub files_total: AtomicU64,
    /// Set by the GUI to stop between two steps.
    pub cancel: AtomicBool,
    current: Mutex<String>,
    /// Size of the file being written, and the device counter at its start.
    in_flight: AtomicU64,
    mark: AtomicU64,
}

impl Progress {
    /// The item being worked on.
    pub fn current(&self) -> String {
        self.current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Names the item being worked on.
    pub fn set_current(&self, name: &str) {
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = name.to_string();
    }

    fn begin_write(&self, name: &str, size: u64) {
        self.set_current(name);
        self.mark
            .store(DEVICE_WRITTEN.load(Ordering::Relaxed), Ordering::Relaxed);
        self.in_flight.store(size, Ordering::Relaxed);
    }

    fn end_write(&self) {
        let size = self.in_flight.swap(0, Ordering::Relaxed);
        self.done.fetch_add(size, Ordering::Relaxed);
        self.files_done.fetch_add(1, Ordering::Relaxed);
    }

    /// Bytes done, counting the part of the current file already on the
    /// device (an estimate: metadata is written too).
    pub fn bytes_done(&self) -> u64 {
        let written = DEVICE_WRITTEN
            .load(Ordering::Relaxed)
            .saturating_sub(self.mark.load(Ordering::Relaxed));
        self.done.load(Ordering::Relaxed) + written.min(self.in_flight.load(Ordering::Relaxed))
    }

    /// True once the user asked to stop.
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

/// Result of an extraction.
#[derive(Debug, Default)]
pub struct ExtractReport {
    /// Files written.
    pub files: usize,
    /// Symlinks (and too deep folders) skipped.
    pub skipped: usize,
    /// Stopped by the user.
    pub cancelled: bool,
}

/// Severity of a log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    /// Success.
    Ok,
    /// Error.
    Err,
    /// Information.
    Info,
}

/// Complete application state.
pub struct App {
    /// The hold on a volume with mmp was lost (said once).
    mmp_lost: bool,
    /// The master key of the LUKS container being opened or open.
    luks_key: Option<LuksKey>,
    /// The key the user unlocked a container with (kept for a second open).
    luks_unlocked: Option<LuksKey>,
    /// (source path, realtime device) chosen by the user for an XFS volume.
    xfs_rt: Option<(String, String)>,
    /// The open XFS volume has a realtime section and none was given.
    xfs_rt_missing: bool,
    /// Devices of the volume that spans several were not found: the user can
    /// name them (`add_device`).
    members_missing: bool,
    /// Loaded interface strings.
    pub lang: Lang,
    /// Active locale tag.
    pub locale: String,
    /// Persisted preferences.
    pub settings: Settings,
    /// Current theme choice.
    pub theme: ThemeChoice,

    /// Source path text field (advanced; the drop list is the normal way).
    pub source_path: String,
    /// Write mode opt-in.
    pub write_mode: bool,
    /// Why the last request to write was refused, until the GUI shows it.
    pub write_refused: Option<String>,
    /// Every reason the last write open was refused (the engine's English
    /// messages; `Lang::shown` puts them in the language).
    pub write_reasons: Vec<String>,
    /// Why the open volume could not be opened for writing (kept for the
    /// volume information window).
    pub ro_reason: Option<String>,
    /// Allow reading dirty filesystems.
    pub allow_dirty: bool,
    /// Selected partition (0 = automatic).
    pub partition: usize,
    /// Disks offered in the drop list, enumerated without special rights.
    pub disk_choices: Vec<crate::diskenum::DiskChoice>,
    /// The last open failed with "Access denied" (os error 5): the UI offers
    /// the one-click restart as administrator while this is set.
    pub needs_admin: bool,
    /// Open volume.
    pub target: Option<Target>,
    /// Partitions of the current source.
    pub parts: Vec<Partition>,
    /// Entries of the volume selector.
    pub volumes: Vec<Volume>,
    /// Origin of the open volume.
    pub opened: Option<OpenedVolume>,
    /// Files being edited in place (see `editing`).
    pub edits: crate::editing::Edits,

    /// Current directory components.
    pub cwd: Vec<String>,
    /// Directory listing of the current folder.
    pub entries: Vec<Entry>,
    /// Selected entry index.
    pub selected: Option<usize>,
    /// Log panel visible.
    pub show_log: bool,
    /// Preview panel visible.
    pub show_preview: bool,
    /// Preview text (plain or hex).
    pub preview: String,
    /// Preview content is plain text.
    pub preview_is_text: bool,
    /// The preview is a message about the entry, not its content.
    pub preview_note: bool,

    /// Busy label while a blocking operation runs.
    pub busy: Option<String>,
    /// Operation log.
    pub log: Vec<(LogKind, String)>,
    /// Status bar text.
    pub status: String,
}

impl Default for App {
    fn default() -> Self {
        let settings = Settings::load();
        let locale = if settings.language.is_empty() {
            crate::lang::detect_system_locale()
        } else {
            settings.language.clone()
        };
        let theme = ThemeChoice::from_str(&settings.theme);
        App {
            lang: Lang::load(&locale),
            locale: locale.clone(),
            settings: settings.clone(),
            theme,
            source_path: String::new(),
            write_mode: false,
            write_refused: None,
            write_reasons: Vec::new(),
            ro_reason: None,
            allow_dirty: false,
            partition: 0,
            disk_choices: crate::diskenum::list_disks(),
            needs_admin: false,
            mmp_lost: false,
            luks_key: None,
            luks_unlocked: None,
            xfs_rt: None,
            xfs_rt_missing: false,
            members_missing: false,
            target: None,
            parts: Vec::new(),
            volumes: Vec::new(),
            opened: None,
            edits: crate::editing::Edits::default(),
            cwd: Vec::new(),
            entries: Vec::new(),
            selected: None,
            // The panels are as the last run left them (closed at first).
            show_log: settings.show_log,
            show_preview: settings.show_preview,
            preview: String::new(),
            preview_is_text: true,
            preview_note: false,
            busy: None,
            log: Vec::new(),
            status: String::new(),
        }
    }
}

/// True when an open failure is Windows' `ERROR_ACCESS_DENIED` (os error 5)
/// or the host's permission error — the case where reading a whole physical
/// disk requires Administrator and the UI should explain that instead of
/// showing a raw error.
fn is_access_denied(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(5) || e.kind() == std::io::ErrorKind::PermissionDenied
}

/// Same check for a filesystem error wrapping an I/O failure.
fn fs_is_access_denied(e: &FsError) -> bool {
    matches!(e, FsError::Io(io) if is_access_denied(io))
}

/// How an edit begins.
pub enum EditStart {
    /// Nothing to do (the status line says why, when it matters).
    No,
    /// The file is already being edited: open its working copy again.
    Reopen(std::path::PathBuf),
    /// Extract it, then open it.
    Extract {
        /// Extraction into the private folder.
        plan: ExtractPlan,
        /// Volume the file belongs to.
        volume: String,
        /// Folder of the volume that holds it.
        folder: String,
        /// Its name there.
        name: String,
        /// The private folder of the working copy.
        dir: std::path::PathBuf,
        /// Size of the file, in bytes.
        size: u64,
    },
}

/// Properties of Ext4 and btrfs: everything (their engines are not behind the
/// `Engine` trait).
trait ClassicCaps {
    fn property_caps(&self) -> crate::fs_engine::PropCaps {
        crate::fs_engine::PropCaps::ALL
    }
}
impl ClassicCaps for Ext4Fs {}
impl ClassicCaps for BtrfsFs {}

impl App {
    // ---- localization / preferences -------------------------------------

    /// Switches the interface language and persists it.
    pub fn set_language(&mut self, tag: &str) {
        self.locale = tag.to_string();
        let old = std::mem::replace(&mut self.lang, Lang::load(tag));
        // What is already on screen follows: the log, the status and the
        // preview.
        for (_, line) in &mut self.log {
            *line = self.lang.relocalize(&old, line);
        }
        self.status = self.lang.relocalize(&old, &self.status);
        if let Some(i) = self.selected {
            self.select_preview(i);
        }
        self.settings.language = tag.to_string();
        if let Err(e) = self.settings.save() {
            self.push_log(LogKind::Err, e);
        }
    }

    /// Switches the theme and persists it.
    pub fn set_theme(&mut self, theme: ThemeChoice) {
        self.theme = theme;
        self.settings.theme = theme.as_str().to_string();
        if let Err(e) = self.settings.save() {
            self.push_log(LogKind::Err, e);
        }
    }

    /// Persists the log/preview panel visibility.
    pub fn persist_panel_prefs(&mut self) {
        self.settings.show_log = self.show_log;
        self.settings.show_preview = self.show_preview;
        if let Err(e) = self.settings.save() {
            self.push_log(LogKind::Err, e);
        }
    }

    // ---- log ------------------------------------------------------------

    /// Appends a line to the operation log (capped at `LOG_CAP` entries).
    pub fn push_log(&mut self, kind: LogKind, msg: String) {
        self.log.push((kind, msg));
        if self.log.len() > LOG_CAP {
            self.log.remove(0);
        }
    }

    // ---- opening / closing ------------------------------------------------

    /// Opens the source path (image, partition or raw device).
    pub fn open_source(&mut self) {
        self.ro_reason = None;
        MISSING.with(|m| m.set(false));
        self.open_source_inner();
        self.members_missing = MISSING.with(|m| m.take());
    }

    fn open_source_inner(&mut self) {
        self.mmp_lost = false;
        // Opened again: what was read before may have changed outside.
        crate::disk::clear_read_cache();
        self.parts.clear();
        self.needs_admin = false;
        let path = self.source_path.trim().to_string();
        if path.is_empty() {
            self.status = self.lang.tr("status.enter_source");
            return;
        }
        crate::applog::info(&format!(
            "open source: {}, partition {}, write requested {}",
            source_kind(&path),
            self.partition,
            self.write_mode
        ));
        if lvm::is_lv_path(&path) {
            return self.open_lv_volume(&path);
        }
        let src = match FileSource::open(&path) {
            Ok(s) => s,
            Err(e) => {
                crate::applog::io_error("open source", &e);
                self.needs_admin = is_access_denied(&e);
                self.status = if self.needs_admin {
                    self.lang.tr("status.access_denied")
                } else {
                    format!("{}: {}", self.lang.tr("status.open_error"), e)
                };
                self.push_log(LogKind::Err, self.say("ui.log_open", &[&path, &e]));
                return;
            }
        };
        self.parts = crate::disk::gpt::scan_partitions(&src);
        let Some(base) = self.volume_offset(&src, &path) else {
            return;
        };
        let mut kind = probe::probe_fs_at(&src, base);
        md::probe_override(&src, base, &self.parts, &mut kind);
        drop(src);
        // Where the volume lies on the device itself (LUKS changes `base`).
        let phys_base = base;
        let mut base = base;
        let mut path = path;
        if kind.as_deref() == Some("mdraid") {
            match self.md_enter(&path, base) {
                Some((assembled, start, inner)) => (path, base, kind) = (assembled, start, inner),
                None => return,
            }
        }
        self.luks_key = None;
        // A key kept for another container (or for no container) is dropped.
        let is_luks = VolumeKind::of(kind.as_deref()) == VolumeKind::Luks;
        if !is_luks
            || self.luks_unlocked.as_ref().is_some_and(|k| k.path != path || k.base != base)
        {
            self.luks_unlocked = None;
        }
        if is_luks {
            match self.luks_enter(&path, base) {
                Some(inner) => {
                    kind = inner;
                    base = 0;
                }
                None => return,
            }
        }
        let mut writable = self.write_mode;
        self.write_reasons.clear();
        if writable && !self.md_can_write(&path) {
            writable = false;
        }
        // What was locked for the last write mode is let go; a new write mode
        // locks again the Windows volumes on the range it will write.
        crate::volume_lock::release_all();
        let mut lock_refused = None;
        if writable && crate::disk::is_device_path(&path) {
            // The handles of the volume that is open must not stand in the lock's way.
            self.target = None;
            self.opened = None;
            let span = self.parts.iter().find(|p| p.start_offset == phys_base).map_or(0, |p| p.size_bytes);
            if let Err(text) = self.lock_for_write(&path, phys_base, span) {
                writable = false;
                lock_refused = Some(text);
            }
        }
        self.dispatch_open(&path, base, writable, &kind);
        if let Some(text) = lock_refused {
            self.write_mode = false;
            self.write_reasons = vec![text.clone()];
            self.write_refused = Some(text.clone());
            self.ro_reason = Some(text.clone());
            self.status = text.clone();
            self.push_log(LogKind::Err, text);
        }
        self.settle_write_open(&path, base, writable, &kind);
    }

    /// Where the volume starts: the partition asked for, the start of the
    /// source when a filesystem is there, or the single partition that
    /// carries a Linux filesystem. `None`: the status says why not.
    fn volume_offset(&mut self, src: &FileSource, path: &str) -> Option<u64> {
        let base = if self.partition > 0 {
            match self.parts.iter().find(|p| p.index == self.partition) {
                Some(p) => p.start_offset,
                None => {
                    self.status = format!(
                        "{} {}",
                        self.lang.tr("status.partition_missing"),
                        self.partition
                    );
                    return None;
                }
            }
        } else if probe::probe_fs_at(src, 0).is_some() {
            0
        } else {
            let with_fs: Vec<_> = self
                .parts
                .iter()
                .filter(|p| p.fs_guess.as_deref().is_some_and(is_linux_fs))
                .collect();
            match with_fs.len() {
                0 => {
                    // A partition table was read but none of its partitions
                    // holds a Linux filesystem: say so, instead of saying that
                    // nothing was recognized.
                    self.status = self.lang.tr(if self.parts.is_empty() {
                        "status.no_fs"
                    } else {
                        "status.no_linux_partition"
                    });
                    crate::applog::warn("open source: no Linux filesystem found");
                    self.push_log(LogKind::Err, self.say("ui.log_no_table", &[&path]));
                    return None;
                }
                1 => with_fs[0].start_offset,
                _ => {
                    self.status = self.lang.tr("status.multiple_partitions");
                    crate::applog::warn("open source: several partitions, one must be chosen");
                    return None;
                }
            }
        };
        Some(base)
    }

    /// After the open: a volume with devices missing, or a write open that was
    /// refused, stays read-only and says why.
    fn settle_write_open(&mut self, path: &str, base: u64, writable: bool, kind: &Option<String>) {
        // A volume that spans devices not found is never opened for writing:
        // the missing part would be written around, or not at all. It opens
        // read-only until the user names the device.
        if writable && MISSING.with(|m| m.get()) {
            self.target = None;
            self.opened = None;
            self.dispatch_open(path, base, false, kind);
            self.write_mode = false;
            self.write_reasons = vec![self.lang.tr("status.write_needs_devices")];
            self.write_refused = Some(self.write_reasons.join("\n"));
            self.ro_reason = self.write_refused.clone();
            self.status = self.lang.tr("status.write_needs_devices");
            return;
        }
        // The write open was refused: stay read-only, so reloading works, and
        // say every reason (the open reports the first one it meets).
        if writable && !self.target.as_ref().is_some_and(|t| t.writable()) {
            let first = self.status.clone();
            if self.target.is_none() {
                self.dispatch_open(path, base, false, kind);
            }
            let mut reasons: Vec<String> = Vec::new();
            for b in self.target.as_ref().map(|t| t.write_blockers()).unwrap_or_default() {
                if !reasons.contains(&b.why) {
                    reasons.push(b.why);
                }
            }
            if reasons.is_empty() {
                reasons.push(first.clone());
            }
            self.write_mode = false;
            self.write_reasons = reasons;
            self.write_refused = Some(self.write_reasons.join("\n"));
            self.ro_reason = self.write_refused.clone();
            self.status = first;
        }
    }

    /// A LUKS container at `base` of `path`. With the key at hand it becomes
    /// the source of the volumes inside and the kind found there is
    /// returned; without it a locked placeholder asks for the passphrase.
    fn luks_enter(&mut self, path: &str, base: u64) -> Option<Option<String>> {
        let known = self
            .luks_unlocked
            .clone()
            .filter(|k| k.path == path && k.base == base);
        if let Some(k) = known {
            let w = match open_volume_source(path, false, &Some(k.clone())) {
                Ok(w) => w,
                Err(e) => {
                    self.status = format!("luks: {e}");
                    self.push_log(LogKind::Err, format!("luks: {e}"));
                    return None;
                }
            };
            let inner = probe::probe_fs_at(&*w, 0);
            if inner.is_none() {
                self.status = self.lang.tr("status.no_fs");
                self.push_log(LogKind::Err, self.say("ui.log_no_table", &[&path]));
                return None;
            }
            self.luks_key = Some(k);
            return Some(inner);
        }
        let info = open_plain_stack(path)
            .map_err(FsError::Io)
            .and_then(|s| crate::fs_luks::Header::read(&*s, base));
        match info {
            Ok(h) => {
                let i = h.info();
                let label = format!("LUKS{} {}", i.version, i.uuid);
                self.status = format!("{label}: passphrase needed");
                self.push_log(LogKind::Info, format!("{label} ({})", i.cipher));
                self.target = Some(Target::Away(Box::new(Away {
                    info: FsInfo {
                        kind: "luks".into(),
                        label: label.clone(),
                        uuid: i.uuid.clone(),
                        block_size: 512,
                        block_count: 0,
                        free_blocks: 0,
                        free_inodes: 0,
                        features: vec![i.cipher.clone()],
                        unknown_features: Vec::new(),
                        needs_journal_recovery: false,
                        warnings: Vec::new(),
                    },
                    writable: false,
                    kind: "luks",
                    locked: vec![crate::fs_core::LockedPart {
                        id: "luks".into(),
                        label,
                        accepts: crate::fs_core::SecretKind::Passphrase,
                    }],
                })));
                self.opened = Some(OpenedVolume {
                    luks: None,
                    keys: Default::default(),
                    path: path.to_string(),
                    base,
                    partition: self.partition,
                    btrfs: false,
                    kind: "luks".into(),
                    members: Vec::new(),
                });
                self.enter_root();
            }
            Err(e) => {
                crate::applog::fs_error("open luks container", &e);
                self.status = format!("luks: {e}");
                self.push_log(LogKind::Err, format!("luks: {e}"));
            }
        }
        None
    }

    /// Inside a LUKS container: finds the other containers of the same
    /// passphrase, so that a volume over several of them can be opened. The
    /// result is kept with the key (reopening does not search again).
    fn luks_find_members(&mut self) {
        if let Some(k) = &mut self.luks_key {
            if !k.scanned {
                k.find_siblings();
                self.luks_unlocked = Some(k.clone());
            }
        }
    }

    fn open_btrfs(&mut self, path: &str, base: u64, writable: bool) {
        self.luks_find_members();
        let members = btrfs_members(path, base, &self.luks_key);
        match open_btrfs_devices(&members, writable, &self.luks_key) {
            Ok(fs) => {
                let info = fs.info();
                self.finish_open(Opening {
                    target: Target::Btrfs(Box::new(fs)),
                    shown: ("btrfs".into(), info.label, info.uuid),
                    writable,
                    devices: Some(members.len()),
                    path,
                    base,
                    btrfs: true,
                    kind: String::new(),
                    members,
                });
            }
            Err(e) => self.report_open_error("open btrfs volume", "btrfs", &e),
        }
    }

    /// Success of any open: logs it, keeps what is needed to reopen it and
    /// enters the root folder.
    fn finish_open(&mut self, o: Opening<'_>) {
        let (kind, label, uuid) = o.shown;
        let rw = if o.writable { "read-write" } else { "read-only" };
        crate::applog::info(&match o.devices {
            Some(n) => format!("volume opened: {kind}, {rw}, {n} device(s)"),
            None => format!("volume opened: {kind}, {rw}"),
        });
        let badge = self.lang.tr(if o.writable { "badge.read_write" } else { "badge.read_only" });
        let tail = match o.devices.filter(|&n| n > 1 && VolumeKind::of(Some(&o.kind)) == VolumeKind::Zfs) {
            Some(n) => format!("{n}, {badge}"),
            None => badge,
        };
        self.push_log(LogKind::Ok, format!("{kind} '{label}': {uuid} ({tail})"));
        self.target = Some(o.target);
        self.opened = Some(OpenedVolume {
            luks: self.luks_key.clone(),
            keys: Default::default(),
            path: o.path.to_string(),
            base: o.base,
            partition: self.partition,
            btrfs: o.btrfs,
            kind: o.kind,
            members: o.members,
        });
        self.enter_root();
    }

    /// Failure of any open: the log, the status line and the Administrator
    /// hint when the system said "access denied".
    fn report_open_error(&mut self, what: &str, kind: &str, e: &FsError) {
        crate::applog::fs_error(what, e);
        let denied = fs_is_access_denied(e);
        self.needs_admin = denied;
        self.status = if denied {
            self.lang.tr("status.access_denied")
        } else {
            format!("{kind}: {e}")
        };
        self.push_log(LogKind::Err, self.say("ui.log_open", &[&kind, e]));
    }

    /// Failure to open the source of a volume.
    fn report_source_error(&mut self, path: &str, writable: bool, e: &std::io::Error) {
        crate::applog::io_error("open source for the volume", e);
        self.needs_admin = is_access_denied(e);
        self.status = if self.needs_admin {
            self.lang.tr("status.access_denied")
        } else if let Some(why) = lvm::refusal(e) {
            why
        } else if writable {
            self.lang.tr("status.write_needs_rw_source")
        } else {
            format!("{}: {e}", self.lang.tr("status.open_error"))
        };
        self.push_log(LogKind::Err, self.say("ui.log_open", &[&path, e]));
    }

    fn dispatch_open(&mut self, path: &str, base: u64, writable: bool, kind: &Option<String>) {
        match kind.as_deref() {
            _ if VolumeKind::of(kind.as_deref()) == VolumeKind::Btrfs => {
                self.open_btrfs(path, base, writable)
            }
            Some("lvm2") => self.open_lvm_pv(path, base),
            Some(k) if crate::fs_engine::handles(k) => {
                let k = k.to_string();
                self.open_engine(path, base, writable, &k)
            }
            _ => self.open_ext4(path, base, writable, kind),
        }
    }

    fn open_engine(&mut self, path: &str, base: u64, writable: bool, kind: &str) {
        if VolumeKind::of(Some(kind)).spans() {
            self.luks_find_members();
        }
        let members = match kind {
            "zfs" => zfs_members(path, base, &self.luks_key),
            "f2fs" => f2fs_members(path, base, &self.luks_key),
            "hfsplus" => hfsplus_members(path, base, &self.luks_key),
            "apfs" => apfs_members(path, base, &self.luks_key),
            "xfs" => {
                let rt = self.xfs_rt.as_ref().filter(|(src, _)| src == path).map(|(_, rt)| rt.as_str());
                xfs_members(path, base, &self.luks_key, rt)
            }
            _ => Vec::new(),
        };
        if members.len() > 1 && VolumeKind::of(Some(kind)) == VolumeKind::Zfs {
            return self.open_zfs_pool(path, base, writable, members);
        }
        let src = match open_volume_source(path, writable, &self.luks_key) {
            Ok(src) => src,
            Err(e) => return self.report_source_error(path, writable, &e),
        };
        self.xfs_rt_missing = VolumeKind::of(Some(kind)) == VolumeKind::Xfs
            && crate::fs_xfs::has_realtime(&*src, base)
            && !self.xfs_rt.as_ref().is_some_and(|(s, _)| s == path);
        let opened = if members.len() > 1 {
            drop(src);
            Some(open_members_engine(kind, &members, writable, &self.luks_key))
        } else {
            crate::fs_engine::open(kind, src, base, writable)
        };
        match opened {
            Some(Ok(fs)) => {
                let info = fs.info();
                self.finish_open(Opening {
                    // A volume the engine cannot write opens read-only.
                    writable: writable && fs.writable(),
                    target: Target::Other(fs),
                    shown: (info.kind, info.label, info.uuid),
                    devices: None,
                    path,
                    base,
                    btrfs: false,
                    kind: kind.to_string(),
                    members: if members.len() > 1 { members } else { Vec::new() },
                });
            }
            Some(Err(e)) => self.report_open_error(&format!("open {kind} volume"), kind, &e),
            None => {
                self.status = self.lang.tr("status.no_fs");
            }
        }
    }

    /// A ZFS pool of several devices.
    fn open_zfs_pool(
        &mut self,
        path: &str,
        base: u64,
        writable: bool,
        members: Vec<(String, u64)>,
    ) {
        match open_zfs_devices(&members, writable, &self.luks_key) {
            Ok(fs) => {
                let info = fs.info();
                self.finish_open(Opening {
                    writable: writable && fs.writable(),
                    target: Target::Other(fs),
                    shown: (info.kind, info.label, info.uuid),
                    devices: Some(members.len()),
                    path,
                    base,
                    btrfs: false,
                    kind: "zfs".to_string(),
                    members,
                });
            }
            Err(e) => self.report_open_error("open zfs pool", "zfs", &e),
        }
    }

    fn open_ext4(&mut self, path: &str, base: u64, writable: bool, kind: &Option<String>) {
        if self.partition > 0 && !self.parts.iter().any(|p| p.index == self.partition) {
            self.status = format!(
                "{} {}",
                self.lang.tr("status.partition_missing"),
                self.partition
            );
            return;
        }
        self.luks_find_members();
        let open = open_volume_source(path, writable, &self.luks_key);
        let journal_dev = ext4_journal_device(path, base, &self.luks_key);
        let src = match open {
            Ok(src) => src,
            Err(e) => return self.report_source_error(path, writable, &e),
        };
        let opts = Ext4OpenOptions {
            allow_dirty: self.allow_dirty,
            writable,
        };
        let journal = journal_dev.as_ref().and_then(|(jp, jb)| {
            open_volume_source(jp, writable, &self.luks_key).ok().map(|s| (s, *jb))
        });
        match Ext4Fs::open_with_journal(src, base, journal, &opts) {
            Ok(fs) => {
                let info = fs.info();
                self.finish_open(Opening {
                    target: Target::Ext4(Box::new(fs)),
                    shown: (info.kind, info.label, info.uuid),
                    writable,
                    devices: None,
                    path,
                    base,
                    btrfs: false,
                    kind: String::new(),
                    members: journal_dev.iter().cloned().collect(),
                });
            }
            Err(e) => {
                let k = kind.clone().unwrap_or_else(|| "unknown".into());
                self.report_open_error(&format!("open {k} volume"), &k, &e);
            }
        }
    }

    /// Whether any key or typed secret is still kept in memory.
    pub fn holds_keys(&self) -> bool {
        self.luks_key.is_some()
            || self.luks_unlocked.is_some()
            || self.opened.as_ref().is_some_and(|o| !o.keys.is_empty())
    }

    /// Drops every key kept for the volume: the master key of the LUKS
    /// container (both copies) and, through `opened`, the typed secrets. The
    /// `Secret` and `KeyRing` types overwrite their bytes when dropped.
    pub fn forget_keys(&mut self) {
        self.luks_key = None;
        self.luks_unlocked = None;
    }

    /// Identity of the volume that is open (a working copy belongs to one).
    pub fn volume_key(&self) -> String {
        self.opened.as_ref().map_or_else(String::new, |o| {
            VolumeId {
                path: &o.path,
                base: o.base,
                partition: o.partition,
                kind: &o.kind,
                btrfs: o.btrfs,
            }
            .to_string()
        })
    }

    /// Ends every editing session: copies with nothing left to save are
    /// deleted, the others are kept and reported.
    pub fn edits_end(&mut self) {
        self.sweep_edits(None);
    }

    /// Ends the sessions (all but `keep`) and reports what stays on disk.
    fn sweep_edits(&mut self, keep: Option<&str>) {
        for left in self.edits.sweep(keep) {
            let path = left.local.to_string_lossy().into_owned();
            let line = self.say("ui.log_edit_left", &[&left.name, &path]);
            self.push_log(LogKind::Err, line);
        }
    }

    /// Edits whose saved changes have not gone back yet.
    pub fn edits_waiting(&self) -> usize {
        self.edits.waiting()
    }

    /// What double click / Edit does on the selected file.
    pub fn edit_start(&mut self) -> EditStart {
        if !self.can_write() {
            self.status = self.lang.tr("status.write_unavailable");
            return EditStart::No;
        }
        let Some(entry) = self.selected.and_then(|i| self.entries.get(i)).cloned() else {
            self.status = self.lang.tr("status.need_select");
            return EditStart::No;
        };
        if entry.is_dir || entry.is_symlink {
            return EditStart::No;
        }
        // Room for the working copy where Windows keeps temporary files.
        if let Some(free) = crate::editing::free_space(&std::env::temp_dir()) {
            let need = crate::editing::space_needed(entry.size);
            if free < need {
                let mb = |n: u64| n.div_ceil(1 << 20);
                let (need, free) = (mb(need), mb(free));
                self.status = self.say("ui.edit_nospace", &[&need, &free]);
                return EditStart::No;
            }
        }
        let (volume, folder) = (self.volume_key(), self.current_path());
        if let Some(local) = self.edits.find(&volume, &folder, &entry.name) {
            return EditStart::Reopen(local);
        }
        let Some(vol) = self.opened.clone() else {
            return EditStart::No;
        };
        let dir = match self.edits.make_dir() {
            Ok(d) => d,
            Err(e) => {
                self.status = format!("{}: {e}", self.lang.tr("ui.edit_open_fail"));
                return EditStart::No;
            }
        };
        let dest = dir.join(host_name(&entry.name));
        let plan = ExtractPlan {
            vol,
            allow_dirty: self.allow_dirty,
            src: join_path(&folder, &entry.name),
            entry: entry.clone(),
            dest: dest.to_string_lossy().into_owned(),
        };
        EditStart::Extract {
            plan,
            volume,
            folder,
            size: entry.size,
            name: entry.name,
            dir,
        }
    }

    /// The working copy is extracted: start watching it.
    pub fn edit_register(&mut self, volume: &str, folder: &str, name: &str, dir: &std::path::Path, local: &std::path::Path) -> bool {
        self.edits
            .add(volume, folder, name, dir, local, std::time::Instant::now())
    }

    /// Looked at every second: the next saved file to put back, if any.
    pub fn edit_poll(&mut self) -> Option<TaskOp> {
        if self.edits.is_empty() {
            return None;
        }
        let key = self.volume_key();
        // Sessions of another volume end here.
        if !self.edits.only(&key) {
            self.sweep_edits(Some(&key));
        }
        if !self.can_write() || self.is_away() {
            return None;
        }
        let i = self.edits.ready(&key, std::time::Instant::now())?;
        let (folder, name, local) = self.edits.job(i)?;
        self.edits.sent(i);
        Some(TaskOp::SaveEdit {
            folder,
            name,
            local: local.to_string_lossy().into_owned(),
        })
    }

    /// Closes the current volume.
    pub fn close_target(&mut self) {
        crate::volume_lock::release_all();
        self.ro_reason = None;
        self.write_reasons.clear();
        EXTRA.with(|e| e.borrow_mut().clear());
        self.members_missing = false;
        self.edits_end();
        self.target = None;
        self.opened = None;
        self.xfs_rt = None;
        self.xfs_rt_missing = false;
        self.forget_keys();
        self.entries.clear();
        self.cwd.clear();
        self.selected = None;
        self.preview.clear();
        self.status = self.lang.tr("status.closed");
    }

    /// Toggles write mode; reopens the volume when one is loaded.
    pub fn set_write_mode(&mut self, on: bool) {
        if self.write_mode && !on {
            self.push_log(LogKind::Info, self.lang.tr("log.write_mode_off"));
        }
        self.write_mode = on;
        if on {
            self.push_log(LogKind::Info, self.lang.tr("log.write_mode_on"));
        }
        if self.target.is_some() {
            self.open_source();
        }
    }

    // ---- navigation ---------------------------------------------------------

    /// Whether the open XFS volume has a realtime section on a device the
    /// user has to name (`set_xfs_rt`): without it the volume is read-only.
    pub fn needs_xfs_rt(&self) -> bool {
        self.target.is_some() && self.xfs_rt_missing
    }

    /// The text key of what the user has to name for the volume to open in
    /// full: the realtime device of an XFS volume or a missing device of a
    /// volume that spans several.
    pub fn needs_device(&self) -> Option<&'static str> {
        if self.needs_xfs_rt() {
            Some("status.pick_rt")
        } else if self.members_missing {
            Some("status.pick_member")
        } else {
            None
        }
    }

    /// Gives the device asked for by `needs_device` and opens the volume
    /// again.
    pub fn add_device(&mut self, path: &str) {
        if self.needs_xfs_rt() {
            return self.set_xfs_rt(path);
        }
        EXTRA.with(|e| {
            let mut e = e.borrow_mut();
            if !e.iter().any(|p| p == path) {
                e.push(path.to_string());
            }
        });
        // The containers beside a LUKS one are looked for again.
        for k in [&mut self.luks_key, &mut self.luks_unlocked].into_iter().flatten() {
            k.scanned = false;
        }
        if self.write_refused.is_some() {
            self.write_mode = true;
            self.write_refused = None;
        }
        self.open_source();
        // A device that was not taken as part of the volume (not one of its
        // devices, or of another size) is forgotten, with the reason said.
        let used = self.opened.as_ref().is_some_and(|o| o.members.iter().any(|(p, _)| p == path));
        if !used && self.members_missing {
            EXTRA.with(|e| e.borrow_mut().retain(|p| p != path));
            self.status = self.lang.tr("status.device_rejected");
            self.push_log(LogKind::Err, self.lang.tr("status.device_rejected"));
        }
    }

    /// Names the realtime device of the open XFS volume and opens it again
    /// with it.
    pub fn set_xfs_rt(&mut self, rt_path: &str) {
        self.xfs_rt = Some((self.source_path.clone(), rt_path.to_string()));
        // A write open that was refused only for lack of the device is asked
        // for again.
        if self.write_refused.is_some() {
            self.write_mode = true;
            self.write_refused = None;
        }
        self.open_source();
    }

    /// The encrypted parts of the open volume that are still locked.
    pub fn locked_parts(&self) -> Vec<crate::fs_core::LockedPart> {
        self.target.as_ref().map(|t| t.locked()).unwrap_or_default()
    }

    /// Unlocks one part with the secret the user typed. A wrong secret
    /// changes nothing. On success the secret is kept in memory for the
    /// other handles of this volume and the folder is listed again.
    pub fn unlock_part(&mut self, part: &str, secret: &str) -> FsResult<()> {
        if VolumeKind::of(Some(part)) == VolumeKind::Luks {
            let o = self
                .opened
                .clone()
                .filter(|o| VolumeKind::of(Some(&o.kind)) == VolumeKind::Luks)
                .ok_or_else(|| FsError::NotFound(part.to_string()))?;
            let src = open_plain_stack(&o.path).map_err(FsError::Io)?;
            let h = crate::fs_luks::Header::read(&*src, o.base)?;
            // `keyfile:PATH` takes the bytes of a key file (cryptsetup
            // `--key-file`: the whole file, no newline stripped).
            let pass = crate::crypto::Secret::new(match secret.strip_prefix("keyfile:") {
                Some(path) => {
                    let b = std::fs::read(path.trim()).map_err(FsError::Io)?;
                    if b.len() > KEY_FILE_CAP {
                        return Err(FsError::WriteRefused("luks: key file over 8 MiB".into()));
                    }
                    b
                }
                None => secret.as_bytes().to_vec(),
            });
            let Some(mk) = h.master_key(&*src, o.base, pass.as_bytes())? else {
                return Err(FsError::WriteRefused("luks: wrong passphrase".into()));
            };
            drop(src);
            self.luks_unlocked = Some(LuksKey {
                path: o.path,
                base: o.base,
                mk,
                pass,
                siblings: Vec::new(),
                scanned: false,
            });
            self.open_source();
            return Ok(());
        }
        let target = self
            .target
            .as_mut()
            .ok_or_else(|| FsError::NotFound(part.to_string()))?;
        target.unlock(part, secret)?;
        if let Some(opened) = &mut self.opened {
            opened.keys.add(part, secret);
        }
        self.refresh();
        Ok(())
    }

    fn enter_root(&mut self) {
        self.cwd.clear();
        self.refresh();
    }

    /// Current path as "/a/b".
    pub fn current_path(&self) -> String {
        if self.cwd.is_empty() {
            "/".into()
        } else {
            format!("/{}", self.cwd.join("/"))
        }
    }

    /// Re-enumerates the disks offered in the drop list (no special rights).
    pub fn refresh_disks(&mut self) {
        self.disk_choices = crate::diskenum::list_disks();
        self.volumes = scan_volumes(&self.disk_choices);
        let n = self.disk_choices.len();
        self.push_log(LogKind::Info, self.say("ui.log_disks", &[&n]));
    }

    /// Sets the source path (disk or image chosen by the user) and opens it.
    /// The GUI resolves the file dialog and hands the result here, so the
    /// engine has no host dialog dependency.
    pub fn open_source_path(&mut self, path: &str) {
        self.source_path = path.to_string();
        self.open_source();
    }

    /// One-click restart with Administrator rights: listing disks needs no
    /// special rights, but opening a whole physical disk for reading does
    /// (os error 5, "Access denied").
    pub fn elevate_restart(&mut self) {
        match crate::elevate::restart_elevated() {
            Ok(true) => {
                let _ = self.settings.save();
                self.push_log(LogKind::Info, self.lang.tr("ui.log_restart"));
                std::process::exit(0);
            }
            Ok(false) => {
                self.push_log(LogKind::Err, self.lang.tr("elevate.windows_only"));
            }
            Err(e) => self.push_log(LogKind::Err, self.say("ui.log_elevate_fail", &[&e])),
        }
    }

    /// Reloads the directory listing.
    pub fn refresh(&mut self) {
        if self.is_away() {
            return;
        }
        self.selected = None;
        self.preview.clear();
        let Some(fs) = &self.target else { return };
        match fs.list(&self.current_path()) {
            Ok(mut e) => {
                e.sort_by(|a, b| {
                    b.is_dir
                        .cmp(&a.is_dir)
                        .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                });
                let n = e.len();
                self.entries = e;
                self.status = format!(
                    "{} {} — {}",
                    n,
                    self.lang.tr("status.items"),
                    self.current_path()
                );
            }
            Err(FsError::NotFound(_)) if !self.cwd.is_empty() => {
                // The folder is gone (a destroyed dataset): back up.
                self.cwd.pop();
                self.refresh();
            }
            Err(err) => {
                crate::applog::fs_error("list a folder", &err);
                self.push_log(LogKind::Err, self.say("ui.log_list", &[&err]));
                self.status = format!("{}: {err}", self.lang.tr("status.list_error"));
            }
        }
    }

    /// Opens the directory at `idx` (double click / Enter).
    pub fn open_entry(&mut self, idx: usize) {
        if !self.is_away() && idx < self.entries.len() && self.entries[idx].is_dir {
            let name = self.entries[idx].name.clone();
            self.cwd.push(name);
            self.refresh();
        }
    }

    /// Navigates one level up.
    pub fn go_up(&mut self) {
        if !self.is_away() && self.cwd.pop().is_some() {
            self.refresh();
        }
    }

    /// Navigates to a breadcrumb depth (0 = root).
    pub fn navigate_to_depth(&mut self, depth: usize) {
        if self.is_away() {
            return;
        }
        self.cwd.truncate(depth);
        self.refresh();
    }

    // ---- preview ---------------------------------------------------------

    /// True while a `Task` has the engine.
    fn is_away(&self) -> bool {
        matches!(self.target, Some(Target::Away(_)))
    }

    /// Loads a preview of the entry at `idx` (text or hex dump).
    pub fn select_preview(&mut self, idx: usize) {
        if self.is_away() {
            return;
        }
        self.selected = Some(idx);
        self.preview.clear();
        self.preview_is_text = true;
        self.preview_note = false;
        let (Some(fs), Some(e)) = (&self.target, self.entries.get(idx)) else {
            return;
        };
        let path = join_path(&self.current_path(), &e.name);
        let shown = render_preview(fs.as_fs(), &self.lang, &path, e);
        self.show_preview_content(shown);
    }

    fn show_preview_content(&mut self, shown: PreviewContent) {
        self.preview = shown.text;
        self.preview_is_text = shown.is_text;
        self.preview_note = shown.note;
    }

    /// What loading the preview of `idx` needs, so that the reading happens
    /// without holding the application state.
    pub fn preview_plan(&mut self, idx: usize) -> Option<PreviewPlan> {
        if self.is_away() || self.selected != Some(idx) {
            return None;
        }
        let entry = self.entries.get(idx)?.clone();
        Some(PreviewPlan {
            vol: self.opened.clone()?,
            allow_dirty: self.allow_dirty,
            idx,
            path: join_path(&self.current_path(), &entry.name),
            entry,
            lang: self.lang.clone(),
        })
    }

    /// Shows a loaded preview, unless the selection moved on meanwhile.
    pub fn apply_preview(&mut self, plan: &PreviewPlan, shown: PreviewContent) {
        let current = self
            .entries
            .get(plan.idx)
            .map(|e| join_path(&self.current_path(), &e.name));
        if !self.is_away()
            && self.selected == Some(plan.idx)
            && current.as_deref() == Some(&plan.path)
        {
            self.show_preview_content(shown);
        }
    }

    // ---- Linux metadata ----------------------------------------------------

    /// Owner, permissions, marks and attributes of the selected entry.
    pub fn selected_metadata(&self) -> Option<Metadata> {
        let name = self.entries.get(self.selected?)?.name.clone();
        self.metadata_of(&name)
    }

    /// Owner, permissions, marks and attributes of a named entry of the
    /// folder on screen.
    pub fn metadata_of(&self, name: &str) -> Option<Metadata> {
        let path = join_path(&self.current_path(), name);
        let read = |t: &Target| -> FsResult<Metadata> {
            Ok(match t {
                Target::Ext4(f) => {
                    let (mode, uid, gid) = f.ownership(&path)?;
                    let (immutable, append) = f.protection(&path)?;
                    Metadata {
                        mode,
                        uid,
                        gid,
                        immutable,
                        append,
                        attributes: f.attributes(&path)?,
                        caps: crate::fs_engine::PropCaps::ALL,
                    }
                }
                Target::Btrfs(f) => {
                    let (mode, uid, gid) = f.ownership(&path)?;
                    let (immutable, append) = f.protection(&path)?;
                    Metadata {
                        mode,
                        uid,
                        gid,
                        immutable,
                        append,
                        attributes: f.attributes(&path)?,
                        caps: crate::fs_engine::PropCaps::ALL,
                    }
                }
                Target::Other(f) => {
                    let (mode, uid, gid) = f.ownership(&path)?;
                    let (immutable, append) = f.protection(&path)?;
                    Metadata {
                        mode,
                        uid,
                        gid,
                        immutable,
                        append,
                        attributes: f.attributes(&path)?,
                        caps: f.property_caps(),
                    }
                }
                Target::Away(_) => return Err(FsError::NotFound(path.clone())),
            })
        };
        read(self.target.as_ref()?).ok()
    }

    // ---- extraction (read) --------------------------------------------------

    /// Plans the extraction of the selected entry into a host folder.
    pub fn extract_plan(&mut self, folder: &str) -> Option<ExtractPlan> {
        let vol = self.opened.clone()?;
        let Some(entry) = self.selected.and_then(|i| self.entries.get(i)).cloned() else {
            self.status = self.lang.tr("status.need_select");
            return None;
        };
        let src = join_path(&self.current_path(), &entry.name);
        let dest = std::path::Path::new(folder)
            .join(host_name(&entry.name))
            .to_string_lossy()
            .into_owned();
        Some(ExtractPlan {
            vol,
            allow_dirty: self.allow_dirty,
            src,
            entry,
            dest,
        })
    }

    /// Plans extracting each of the named entries of the folder on screen
    /// into the host folder `folder` (a drag let go over a folder).
    pub fn drag_plans(&self, names: &[String], folder: &str) -> Vec<ExtractPlan> {
        let Some(vol) = self.opened.clone() else {
            return Vec::new();
        };
        let cur = self.current_path();
        self.entries
            .iter()
            .filter(|e| names.contains(&e.name))
            .map(|e| ExtractPlan {
                vol: vol.clone(),
                allow_dirty: self.allow_dirty,
                src: join_path(&cur, &e.name),
                entry: e.clone(),
                dest: std::path::Path::new(folder)
                    .join(host_name(&e.name))
                    .to_string_lossy()
                    .into_owned(),
            })
            .collect()
    }

    /// What dragging the named entries of the folder on screen out of the
    /// window needs, detached from the application state.
    pub fn drag_source(&self, names: &[String]) -> Option<DragSource> {
        let vol = self.opened.clone()?;
        let cur = self.current_path();
        let roots: Vec<(String, Entry)> = self
            .entries
            .iter()
            .filter(|e| names.contains(&e.name))
            .map(|e| (join_path(&cur, &e.name), e.clone()))
            .collect();
        (!roots.is_empty()).then(|| DragSource {
            vol,
            allow_dirty: self.allow_dirty,
            roots,
            reader: None,
        })
    }

    /// Reports the end of an extraction.
    pub fn finish_extract(&mut self, plan: &ExtractPlan, result: FsResult<ExtractReport>) {
        match result {
            Ok(r) if r.cancelled => {
                self.push_log(
                    LogKind::Info,
                    self.say("ui.log_extract_cancel", &[&plan.src]),
                );
                self.status = self.lang.tr("ui.cancelled");
            }
            Ok(r) => {
                crate::applog::info(&format!(
                    "extract finished: {} files, {} skipped",
                    r.files, r.skipped
                ));
                self.push_log(
                    LogKind::Ok,
                    self.say(
                        "ui.log_extract_ok",
                        &[&plan.src, &plan.dest, &r.files, &r.skipped],
                    ),
                );
                self.status = format!(
                    "{} {} ({} {})",
                    self.lang.tr("status.extracted"),
                    plan.dest,
                    r.files,
                    self.lang.tr("ui.files_word")
                );
            }
            Err(err) => {
                crate::applog::fs_error("extract", &err);
                self.push_log(LogKind::Err, self.say("ui.log_extract", &[&err]));
                self.status = format!("{}: {err}", self.lang.tr("status.extract_error"));
            }
        }
    }

    // ---- write operations (ext4 and btrfs) -----------------------------------

    /// Whether the open volume is btrfs (the only one with subvolumes).
    pub fn is_btrfs(&self) -> bool {
        matches!(self.target, Some(Target::Btrfs(_)))
    }

    /// What `path` is in a volume with datasets (ZFS).
    pub fn dataset_at(&self, path: &str) -> Option<crate::fs_engine::DatasetInfo> {
        match &self.target {
            Some(Target::Other(fs)) => fs.dataset_info(path),
            _ => None,
        }
    }

    /// The dataset or snapshot a dataset command acts on: the selected
    /// entry when it is one, otherwise the folder on screen.
    pub fn dataset_target(&self) -> Option<(String, crate::fs_engine::DatasetInfo)> {
        if let Some(p) = self.selected_full_path() {
            if let Some(i) = self.dataset_at(&p) {
                return Some((p, i));
            }
        }
        let p = self.current_path();
        self.dataset_at(&p).map(|i| (p, i))
    }

    /// Whether the open volume can copy a file by sharing its blocks.
    pub fn can_reflink(&self) -> bool {
        matches!(&self.target, Some(Target::Other(fs)) if fs.supports_reflink())
    }

    /// True when the open engine accepts writes.
    pub fn can_write(&self) -> bool {
        matches!(&self.target, Some(t) if t.writable() && self.write_mode)
    }

    /// Only a file can be verified.
    pub fn can_verify(&self) -> bool {
        self.selected
            .and_then(|i| self.entries.get(i))
            .is_some_and(|e| !e.is_dir && !e.is_symlink)
    }

    /// Called every few seconds while the program is idle: a volume held
    /// through mmp keeps its sequence number moving, so no other system
    /// takes it. Says it once if the hold is lost.
    pub fn keep_alive(&mut self) {
        let Some(Target::Ext4(fs)) = self.target.as_ref() else {
            return;
        };
        if self.mmp_lost || !fs.holds_mmp() {
            return;
        }
        if let Err(e) = fs.keep_alive() {
            self.mmp_lost = true;
            crate::applog::warn("mmp: the hold on the volume was lost");
            let text = self.lang.shown(&e.to_string());
            self.status = text.clone();
            self.push_log(LogKind::Err, text);
        }
    }

    /// What the volume information window shows (`None` with no volume open).
    pub fn volume_info(&self) -> Option<VolumeInfoView> {
        let tgt = self.target.as_ref()?;
        let info = tgt.info();
        let t = |k: &str| self.lang.tr(k);
        let mut rows: Vec<(String, String)> = vec![(t("info.system"), tgt.kind().to_string())];
        if !info.label.is_empty() {
            rows.push((t("info.label"), info.label.clone()));
        }
        if !info.uuid.is_empty() {
            rows.push((t("info.uuid"), info.uuid.clone()));
        }
        let (bs, total, free) = (info.block_size, info.block_count, info.free_blocks);
        if bs > 0 && total > 0 {
            rows.push((
                t("info.size"),
                self.say("info.size_free", &[&human_bytes(bs * total), &human_bytes(bs * free)]),
            ));
        }
        if bs > 0 {
            rows.push((t("info.block"), human_bytes(bs)));
        }
        if info.free_inodes > 0 {
            rows.push((t("info.inodes"), info.free_inodes.to_string()));
        }
        rows.push((
            t("info.journal"),
            if info.needs_journal_recovery { t("info.journal_pending") } else { t("info.journal_clean") },
        ));
        if let Some(o) = &self.opened {
            let leaf = |p: &str| p.rsplit(['\\', '/']).next().unwrap_or(p).to_string();
            let names: Vec<String> = if o.members.len() > 1 {
                o.members.iter().map(|(p, _)| leaf(p)).collect()
            } else {
                vec![leaf(&o.path)]
            };
            let names = md::device_names(&o.path).unwrap_or(names);
            if o.luks.is_some() {
                rows.push((t("info.devices"), format!("{} (LUKS)", names.join(", "))));
            } else {
                rows.push((t("info.devices"), names.join(", ")));
            }
            rows.extend(md::info_rows(&self.lang, &o.path));
        }
        rows.extend(self.use_rows());
        let writable = tgt.writable() && self.write_mode;
        // What prevents writing, from the volume itself (also when the Write
        // switch is off): the journal line and the features in red.
        let found = if writable { Vec::new() } else { tgt.write_blockers() };
        let mut red_rows = Vec::new();
        if let Some(j) = found.iter().find(|b| b.item == crate::fs_engine::BlockItem::Journal) {
            let label = t("info.journal");
            if let Some(i) = rows.iter().position(|(k, _)| *k == label) {
                red_rows.push(i);
                if !info.needs_journal_recovery {
                    rows[i].1 = if j.dirty { t("info.journal_dirty") } else { t("info.journal_none") };
                }
            }
        }
        let mut blocking_features: Vec<String> = Vec::new();
        for b in &found {
            if let crate::fs_engine::BlockItem::Feature(names) = &b.item {
                for n in names.split(", ").filter(|n| !n.is_empty()) {
                    if !blocking_features.iter().any(|x| x == n) {
                        blocking_features.push(n.to_string());
                    }
                }
            }
        }
        let red = !red_rows.is_empty() || !blocking_features.is_empty();
        let reason = if writable || red {
            None
        } else if !self.write_mode && found.is_empty() {
            Some(t("info.write_off"))
        } else if let Some(b) = found.first() {
            // A reason with no line of its own to turn red.
            Some(self.lang.shown(&b.why))
        } else {
            Some(t("info.write_engine"))
        };
        Some(VolumeInfoView {
            rows,
            features: info.features.clone(),
            unknown_features: info.unknown_features.clone(),
            writable,
            reason,
            red_rows,
            blocking_features,
        })
    }

    /// The dictionary text of `key` with `{0}`, `{1}`... replaced by `args`
    /// (in one pass: a file name holding braces is left alone).
    pub fn say(&self, key: &str, args: &[&dyn std::fmt::Display]) -> String {
        fill(&self.lang, key, args)
    }

    /// Lends the engine to a `Task`, which runs without the application
    /// state so the window stays alive. Give it back with `end_task`.
    pub fn begin_task(&mut self, op: TaskOp) -> Option<Task> {
        let entry = self.selected.and_then(|i| self.entries.get(i)).cloned();
        let refused = match &op {
            TaskOp::Verify | TaskOp::Compare(_) if self.can_verify() => None,
            TaskOp::Verify | TaskOp::Compare(_) => Some("status.need_select"),
            TaskOp::VerifyMany(names)
                if names.iter().any(|n| {
                    self.entries
                        .iter()
                        .any(|e| &e.name == n && !e.is_dir && !e.is_symlink)
                }) =>
            {
                None
            }
            TaskOp::VerifyMany(_) => Some("status.need_select"),
            _ if !self.can_write() => Some("status.write_unavailable"),
            TaskOp::Rename(_)
            | TaskOp::HardLink(_)
            | TaskOp::Reflink(_)
            | TaskOp::Permissions { .. }
            | TaskOp::Protect { .. }
            | TaskOp::Attribute { .. }
                if entry.is_none() =>
            {
                Some("status.need_select")
            }
            TaskOp::Import { local, name } if local.trim().is_empty() || name.trim().is_empty() => {
                Some("status.import_fields")
            }
            TaskOp::Mkdir(name) if name.trim().is_empty() => Some("status.folder_name"),
            TaskOp::Subvolume(name) if name.trim().is_empty() => Some("status.folder_name"),
            TaskOp::DatasetNew { name, .. }
            | TaskOp::DatasetSnapshot { name, .. }
            | TaskOp::DatasetClone { name, .. }
                if name.trim().is_empty() =>
            {
                Some("status.folder_name")
            }
            TaskOp::Delete if entry.is_none() => Some("status.need_select"),
            TaskOp::DeleteMany(names) if names.is_empty() => Some("status.need_select"),
            TaskOp::MoveMany { names, folder } if names.is_empty() || folder.trim().is_empty() => {
                Some("status.need_select")
            }
            TaskOp::PermissionsMany { names, .. } if names.is_empty() => Some("status.need_select"),
            _ => None,
        };
        if let Some(key) = refused {
            self.status = self.lang.tr(key);
            return None;
        }
        let t = self.target.as_ref()?;
        let away = Away {
            info: t.info(),
            writable: t.writable(),
            kind: t.kind(),
            locked: Vec::new(),
        };
        let target = self.target.replace(Target::Away(Box::new(away)))?;
        // The entries a batch works on, as the folder on screen lists them.
        let batch = match &op {
            TaskOp::DeleteMany(names) | TaskOp::MoveMany { names, .. } => names
                .iter()
                .filter_map(|n| self.entries.iter().find(|e| &e.name == n).cloned())
                .collect(),
            TaskOp::VerifyMany(names) => names
                .iter()
                .filter_map(|n| self.entries.iter().find(|e| &e.name == n).cloned())
                .filter(|e| !e.is_dir && !e.is_symlink)
                .collect(),
            _ => Vec::new(),
        };
        Some(Task {
            target,
            op,
            lang: self.lang.clone(),
            cwd: self.current_path(),
            entry,
            batch,
            policy: Policy::none(),
            log: Vec::new(),
            status: String::new(),
            reload: false,
            edit_failed: None,
            edit_saved: None,
        })
    }

    /// Takes the engine back and shows what happened. An engine that
    /// panicked half way is not used again.
    pub fn end_task(&mut self, task: Task, panicked: bool) {
        if panicked {
            crate::applog::error(
                "an operation stopped on an internal error (panic); the volume was closed",
            );
            // A save that was cut short is reported before the work folder goes.
            if let Some(local) = &task.edit_failed {
                self.edits.failed(local);
            }
            self.close_target();
            let msg = self.lang.tr("ui.err_internal");
            self.push_log(LogKind::Err, msg.clone());
            self.status = msg;
            return;
        }
        self.target = Some(task.target);
        for (kind, line) in task.log {
            self.push_log(kind, line);
        }
        if let Some(local) = &task.edit_failed {
            self.edits.failed(local);
        }
        if let Some(local) = &task.edit_saved {
            self.edits.confirmed(local);
        }
        if task.reload {
            self.refresh();
        }
        self.status = task.status;
    }

    /// Human-readable size of the selection (for the status bar).
    pub fn selected_summary(&self) -> String {
        match self.selected {
            Some(i) if i < self.entries.len() => {
                let e = &self.entries[i];
                format!("{} ({})", e.name, human_bytes(e.size))
            }
            _ => String::new(),
        }
    }

    /// Whether the named entry of the folder on screen is a folder (`None`:
    /// it is not listed).
    pub fn is_dir_named(&self, name: &str) -> Option<bool> {
        self.entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.is_dir)
    }

    /// The folders inside `path` of the open volume, by name (the folder
    /// chooser); empty when it cannot be read.
    pub fn subfolders(&self, path: &str) -> Vec<String> {
        let mut names: Vec<String> = self
            .target
            .as_ref()
            .and_then(|t| t.as_fs().list(path).ok())
            .map(|list| {
                list.into_iter()
                    .filter(|e| e.is_dir && !e.is_symlink)
                    .map(|e| e.name)
                    .collect()
            })
            .unwrap_or_default();
        names.sort_by_key(|n| n.to_lowercase());
        names
    }

    /// The folder exists in the open volume.
    pub fn folder_exists(&self, path: &str) -> bool {
        self.target
            .as_ref()
            .is_some_and(|t| t.as_fs().list(path).is_ok())
    }

    /// Full path of the selected entry, if any.
    pub fn selected_full_path(&self) -> Option<String> {
        let name = self.selected_name()?;
        Some(join_path(&self.current_path(), &name))
    }

    /// The names of users and groups the volume knows (`/etc/passwd` and
    /// `/etc/group`), empty when it has none.
    pub fn id_names(&self) -> (Vec<(u32, String)>, Vec<(u32, String)>) {
        let read = |path: &str| {
            self.target
                .as_ref()
                .and_then(|t| t.as_fs().read_file_all(path, 1 << 20).ok())
                .map(|b| crate::perm::parse_ids(&String::from_utf8_lossy(&b)))
                .unwrap_or_default()
        };
        (read("/etc/passwd"), read("/etc/group"))
    }

    /// Name of the selected entry, if any.
    pub fn selected_name(&self) -> Option<String> {
        self.selected
            .filter(|&i| i < self.entries.len())
            .map(|i| self.entries[i].name.clone())
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // The volume closes with the state; the source file handle drops too.
        self.target = None;
    }
}

/// What kind of source a path is (never the path itself), for the log.
fn source_kind(path: &str) -> &'static str {
    let low = path.to_ascii_lowercase();
    if low.starts_with("\\\\.\\physicaldrive") {
        "physical disk"
    } else if low.starts_with("\\\\.\\") || low.starts_with("/dev/") {
        "device"
    } else {
        "image file"
    }
}

/// `App::say` for any dictionary.
fn fill(lang: &Lang, key: &str, args: &[&dyn std::fmt::Display]) -> String {
    let text = lang.tr(key);
    let mut out = String::with_capacity(text.len() + 32);
    let mut rest = text.as_str();
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 1..];
        let arg = tail.find('}').and_then(|j| {
            let n: usize = tail[..j].parse().ok()?;
            Some((args.get(n)?, j))
        });
        match arg {
            Some((a, j)) => {
                out.push_str(&a.to_string());
                rest = &tail[j + 1..];
            }
            None => {
                out.push('{');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Joins a directory path and a name.
pub use conflict::join as join_path;

/// The filesystems this program opens.
pub fn is_linux_fs(kind: &str) -> bool {
    kind.starts_with("ext")
        || kind == "lvm2"
        || matches!(VolumeKind::of(Some(kind)), VolumeKind::Btrfs | VolumeKind::Luks)
        || crate::fs_engine::handles(kind)
        || kind == "mdraid"
}

/// Every volume found on the given disks (partitions, LUKS containers and
/// whole-disk filesystems), in disk order.
fn scan_volumes(disks: &[crate::diskenum::DiskChoice]) -> Vec<Volume> {
    let mut out = Vec::new();
    for d in disks {
        let removable = d.media == crate::diskenum::MediaKind::Removable;
        let make = |partition: usize, fs: Option<String>, size: Option<u64>| Volume {
            path: d.path.clone(),
            partition,
            disk: d.name.clone(),
            name: String::new(),
            fs,
            size,
            removable,
            readable: true,
            model: d.model.clone(),
            windows: false,
            win_fs: String::new(),
        };
        let start = out.len();
        // One open answers both: the partitions and whether the disk reads.
        let probe = FileSource::open(&d.path);
        let mut sector = [0u8; 512];
        let readable = probe
            .as_ref()
            .map_err(|_| ())
            .and_then(|s| crate::disk::DiskSource::read_at(s, 0, &mut sector).map_err(|_| ()))
            .is_ok_and(|n| n == sector.len());
        if let Ok(src) = &probe {
            for p in crate::disk::gpt::scan_partitions(src) {
                if p.fs_guess.as_deref().is_some_and(is_linux_fs) {
                    out.push(Volume {
                        name: p.name.clone(),
                        ..make(p.index, p.fs_guess.clone(), Some(p.size_bytes))
                    });
                }
            }
            if out.len() == start {
                if let Some(k) = probe::probe_fs_at(src, 0).filter(|k| is_linux_fs(k)) {
                    out.push(make(0, Some(k), d.size));
                }
            }
        }
        let linux = out.len() > start;
        // What Windows keeps on the disk, as rows of the same shape.
        for w in &d.windows {
            out.push(Volume {
                name: if w.label.is_empty() {
                    format!("{}:", w.letter)
                } else {
                    format!("{}: {}", w.letter, w.label)
                },
                windows: true,
                win_fs: w.fs.clone(),
                readable,
                ..make(w.partition as usize, None, (w.size > 0).then_some(w.size))
            });
        }
        // A disk that shows nothing yet is still listed (no Linux volume, or
        // not readable without Administrator).
        if out.len() == start || (!linux && !readable) {
            out.push(Volume {
                readable,
                ..make(0, None, d.size)
            });
        }
        // The order of the disk: by partition number (stable).
        out[start..].sort_by_key(|v| v.partition);
    }
    lvm::expand(&mut out);
    md::decorate_volumes(&mut out);
    out
}

/// A Linux file name made safe for the host: no separators, no reserved
/// characters or device names, never "." or "..".
fn host_name(name: &str) -> String {
    let mut n: String = name
        .chars()
        .map(|c| {
            if c.is_control() || "<>:\"/\\|?*".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    while n.ends_with('.') || n.ends_with(' ') {
        n.pop();
    }
    if n.is_empty() {
        return "_".into();
    }
    let stem = n.split('.').next().unwrap_or("").to_ascii_uppercase();
    let numbered = stem.len() == 4
        && (stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.ends_with(|c: char| c.is_ascii_digit());
    if numbered || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        n.insert(0, '_');
    }
    n
}

/// Creates a new host file; an existing one is never overwritten.
fn create_unique(dest: &str) -> std::io::Result<(std::fs::File, std::path::PathBuf)> {
    let base = std::path::PathBuf::from(dest);
    let stem = base
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = base
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();
    let mut path = base.clone();
    let mut n = 1u32;
    loop {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(f) => return Ok((f, path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 1000 => {
                n += 1;
                path = base.with_file_name(format!("{stem} ({n}){ext}"));
            }
            Err(e) => return Err(e),
        }
    }
}

const MAX_DEPTH: u32 = 128;

/// An error that says the volume itself is failing (not just one entry that
/// cannot be changed): a batch stops on it instead of writing any further.
fn volume_failed(e: &FsError) -> bool {
    matches!(
        e,
        FsError::Io(_) | FsError::BadImage(_) | FsError::Corrupt(_) | FsError::Dirty(_)
    )
}

impl App {
    /// Selects the entry at `idx` (no preview load): the GUI highlights the
    /// row at once and asks the worker for the preview.
    pub fn select(&mut self, idx: usize) {
        if idx < self.entries.len() {
            self.selected = Some(idx);
        }
    }
}

/// Opens `path` read-only as the stack of block layers sees it: a logical
/// volume, an assembled array or a plain file or disk.
fn open_plain_stack(path: &str) -> std::io::Result<Box<dyn crate::disk::DiskSource>> {
    match lvm::open_source(path, false, &None) {
        Some(r) => r,
        None => md::open_raw(path, false),
    }
}
