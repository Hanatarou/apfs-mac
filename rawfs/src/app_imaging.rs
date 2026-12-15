//! Glue between the application state and the engines of `imaging` (disk
//! images) and `volume_lock` (locking Windows volumes before write mode, and
//! telling who else uses a disk): the sources the image dialog offers, the
//! words of every result, and the notes shown with the write-mode question
//! and in the volume information window.

use super::*;
use crate::imaging::{ImageError, ImageReport};
use crate::volume_lock::{self, LockFail, UseKind};

/// One thing the "create disk image" dialog can copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageChoice {
    /// What the list shows.
    pub label: String,
    /// Source path handed to `FileSource::open`.
    pub path: String,
    /// First byte of the range inside the source.
    pub base: u64,
    /// Length of the range (0: up to the end of the source).
    pub len: u64,
    /// Name the image file starts from.
    pub stem: String,
}

/// The last part of a path, without its extension.
fn stem_of(path: &str) -> String {
    let leaf = path.rsplit(['\\', '/']).next().unwrap_or(path);
    match leaf.rsplit_once('.') {
        Some((s, _)) if !s.is_empty() => s.to_string(),
        _ => leaf.trim_end_matches(':').to_string(),
    }
}

impl App {
    /// What can be copied into an image: the open volume, the open source as a
    /// whole, every disk of the list and the Windows volumes on them. Works
    /// with nothing open.
    pub fn image_choices(&self) -> Vec<ImageChoice> {
        let mut out = Vec::new();
        if let (Some(_), Some(o)) = (&self.target, &self.opened) {
            // A volume inside a LUKS container is copied as the container
            // (what is on the disk), never as the decrypted data.
            let base = o.luks.as_ref().map_or(o.base, |k| k.base);
            let len = self
                .parts
                .iter()
                .find(|p| p.start_offset == base && o.path == self.source_path)
                .map_or(0, |p| p.size_bytes);
            let name = o.path.rsplit(['\\', '/']).next().unwrap_or(&o.path).to_string();
            let shown = if o.partition > 0 { format!("{name} #{}", o.partition) } else { name.clone() };
            out.push(ImageChoice {
                label: self.say("img_lock.src_volume", &[&shown]),
                path: o.path.clone(),
                base,
                len,
                stem: format!("{}{}", stem_of(&o.path), if o.partition > 0 { format!("-p{}", o.partition) } else { String::new() }),
            });
        }
        let source = self.source_path.trim();
        if !source.is_empty() && (self.target.is_some() || std::path::Path::new(source).exists() || crate::disk::is_device_path(source)) {
            let name = source.rsplit(['\\', '/']).next().unwrap_or(source).to_string();
            out.push(ImageChoice {
                label: self.say("img_lock.src_source", &[&name]),
                path: source.to_string(),
                base: 0,
                len: 0,
                stem: stem_of(source),
            });
        }
        for d in &self.disk_choices {
            let size = d.size.map(human_bytes).unwrap_or_default();
            let model = if d.model.is_empty() { String::new() } else { format!(" {}", d.model) };
            out.push(ImageChoice {
                label: self.say("img_lock.src_disk", &[&d.name, &model, &size]),
                path: d.path.clone(),
                base: 0,
                len: d.size.unwrap_or(0),
                stem: d.name.clone(),
            });
            for v in &d.windows {
                let label = if v.label.is_empty() { String::new() } else { format!(" {}", v.label) };
                let fs = if v.fs.is_empty() { String::new() } else { format!(", {}", v.fs) };
                out.push(ImageChoice {
                    label: self.say("img_lock.src_winvol", &[&v.letter, &label, &format!("{}{fs}", human_bytes(v.size))]),
                    path: format!("\\\\.\\{}:", v.letter),
                    base: 0,
                    len: v.size,
                    stem: format!("{}-{}", d.name, v.letter),
                });
            }
        }
        out
    }

    /// The text of an image error, in the language of the window.
    pub fn image_error_text(&self, e: &ImageError) -> String {
        match e {
            ImageError::Empty => self.lang.tr("img_lock.err_empty"),
            ImageError::BadRange(s) => self.say("img_lock.err_range", &[s]),
            ImageError::SameFile => self.lang.tr("img_lock.err_same_file"),
            ImageError::SameDevice => self.lang.tr("img_lock.err_same_device"),
            ImageError::Source(io) => self.say("img_lock.err_source", &[&self.lang.shown(&io.to_string())]),
            ImageError::Dest(what, io) => {
                self.say("img_lock.err_dest", &[what, &self.lang.shown(&io.to_string())])
            }
            ImageError::VerifyFailed { expected, found } => {
                let (a, b) = (&expected[..expected.len().min(16)], &found[..found.len().min(16)]);
                self.say("img_lock.err_verify", &[&a, &b])
            }
        }
    }

    /// Says how an image copy ended: the status line and the log. Returns
    /// whether an image was made.
    pub fn finish_image(&mut self, dest: &str, result: Result<ImageReport, ImageError>) -> bool {
        match result {
            Ok(r) if r.cancelled => {
                crate::applog::info("image: cancelled by the user, nothing kept");
                self.status = self.lang.tr("img_lock.cancelled");
                self.push_log(LogKind::Info, self.status.clone());
                false
            }
            Ok(r) => {
                crate::applog::info(&format!(
                    "image: {} bytes, {} bad sectors, {} parts, verified {:?}",
                    r.bytes,
                    r.bad_sectors,
                    r.files.len(),
                    r.verified
                ));
                let name = r.files.first().map_or(dest, |f| f.as_str()).to_string();
                self.push_log(
                    LogKind::Ok,
                    self.say("img_lock.log_done", &[&name, &human_bytes(r.bytes), &r.sha256]),
                );
                if r.files.len() > 1 {
                    self.push_log(LogKind::Info, self.say("img_lock.log_parts", &[&r.files.len()]));
                }
                if r.sparse_bytes > 0 {
                    self.push_log(LogKind::Info, self.say("img_lock.log_sparse", &[&human_bytes(r.sparse_bytes)]));
                }
                if r.verified == Some(true) {
                    self.push_log(LogKind::Ok, self.lang.tr("img_lock.log_verified"));
                }
                if r.bad_sectors > 0 {
                    let first: Vec<String> = r.bad_offsets.iter().take(8).map(|o| o.to_string()).collect();
                    self.push_log(
                        LogKind::Err,
                        self.say("img_lock.log_bad", &[&r.bad_sectors, &first.join(", ")]),
                    );
                    self.status = self.say("img_lock.done_bad", &[&r.bad_sectors]);
                } else {
                    self.status = self.say("img_lock.done", &[&human_bytes(r.bytes)]);
                }
                true
            }
            Err(e) => {
                crate::applog::warn("image: failed");
                let text = self.image_error_text(&e);
                self.status = text.clone();
                self.push_log(LogKind::Err, text);
                false
            }
        }
    }

    /// Words for a lock that Windows refused.
    fn lock_text(&self, f: &LockFail) -> String {
        match f {
            LockFail::Access(v) => self.say("img_lock.lock_access", &[v]),
            LockFail::Busy(v) => self.say("img_lock.lock_busy", &[v]),
            LockFail::Other(v, e) => self.say("img_lock.lock_other", &[v, &self.lang.shown(e)]),
        }
    }

    /// Locks and dismounts the Windows volumes on the range about to be
    /// written. `Err` holds the words for the refusal of write mode.
    pub(super) fn lock_for_write(&mut self, path: &str, base: u64, len: u64) -> Result<(), String> {
        match volume_lock::acquire(path, base, len) {
            Ok(0) => Ok(()),
            Ok(n) => {
                let names = volume_lock::held_names().join(", ");
                crate::applog::info(&format!("write mode: {n} Windows volume(s) locked and dismounted"));
                self.push_log(LogKind::Info, self.say("img_lock.log_locked", &[&n, &names]));
                Ok(())
            }
            Err(f) => {
                crate::applog::warn("write mode: a Windows volume could not be locked");
                Err(self.lock_text(&f))
            }
        }
    }

    /// Lines about what else uses the open disk or image: volumes mounted by
    /// Windows, another process, a virtual machine. Empty when nothing is
    /// known to.
    pub fn use_notes(&self) -> Vec<String> {
        let Some(o) = &self.opened else {
            return Vec::new();
        };
        let mut devices: Vec<(String, u64)> = if o.members.len() > 1 {
            o.members.clone()
        } else {
            vec![(o.path.clone(), o.luks.as_ref().map_or(o.base, |k| k.base))]
        };
        devices.dedup();
        let mut lines: Vec<String> = Vec::new();
        for (path, base) in devices {
            let len = if volume_lock::physical_drive_number(&path).is_some() {
                volume_lock::partition_len(&path, base)
            } else {
                0
            };
            for kind in volume_lock::in_use(&path, base, len) {
                let line = match kind {
                    UseKind::Mounted(n) => self.say("img_lock.use_mounted", &[&n.join(", ")]),
                    UseKind::Process(n) if n.is_empty() => self.lang.tr("img_lock.use_process_unknown"),
                    UseKind::Process(n) => self.say("img_lock.use_process", &[&n.join(", ")]),
                    UseKind::VmFile(n) => self.say("img_lock.use_vm_file", &[&n.join(", ")]),
                    UseKind::VmDisk(n) => self.say("img_lock.use_vm_disk", &[&n.join(", ")]),
                };
                if !lines.contains(&line) {
                    lines.push(line);
                }
            }
        }
        lines
    }

    /// The question of the write-mode switch with the notes of `use_notes`
    /// after it.
    pub fn write_question(&self, key: &str) -> String {
        let mut text = self.lang.tr(key);
        let notes = self.use_notes();
        if !notes.is_empty() {
            text.push_str("\n\n");
            text.push_str(&notes.join("\n"));
        }
        text
    }

    /// Rows for the volume information window: who else uses the disk.
    pub(super) fn use_rows(&self) -> Vec<(String, String)> {
        if self.opened.is_none() {
            return Vec::new();
        }
        let notes = self.use_notes();
        let value = if notes.is_empty() { self.lang.tr("img_lock.use_none") } else { notes.join("\n") };
        vec![(self.lang.tr("img_lock.use_label"), value)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stems_of_sources() {
        assert_eq!(stem_of("C:\\images\\disk.img"), "disk");
        assert_eq!(stem_of("\\\\.\\PHYSICALDRIVE2"), "PHYSICALDRIVE2");
        assert_eq!(stem_of("\\\\.\\D:"), "D");
        assert_eq!(stem_of("/dev/sdb"), "sdb");
    }
}
