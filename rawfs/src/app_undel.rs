//! Deleted file recovery for the window: the search and the copy run on their
//! own read-only handle of the open volume (the one in the window, read-only
//! or read-write, is not touched), with progress and cancellation.

use super::*;
use std::collections::{HashMap, HashSet};
pub use crate::fs_ext4::undel::{
    Candidate as UndelCandidate, Kind as UndelKind, Origin as UndelOrigin, Phase as UndelPhase, State as UndelState,
    Step as UndelStep,
};
use crate::fs_ext4::undel::{Phase, Scan, Step};

/// Everything a search needs, detached from the application state.
#[derive(Clone)]
pub struct UndelPlan {
    vol: OpenedVolume,
    allow_dirty: bool,
}

/// The result of a search, with what the copy needs to find the volume again.
pub struct UndelScan {
    plan: UndelPlan,
    /// What was found.
    pub scan: Scan,
}

/// The texts the copy needs, localized by the caller.
#[derive(Clone, Debug, Default)]
pub struct UndelTexts {
    /// Folder name for files whose folder is not known.
    pub unknown_folder: String,
    /// Added before the extension of a partly overwritten file.
    pub partial_suffix: String,
    /// Shown while the volume is read.
    pub phases: Vec<(UndelPhase, String)>,
}

/// What a copy did.
#[derive(Debug, Default, Clone)]
pub struct UndelReport {
    /// Files written.
    pub files: usize,
    /// Folders made.
    pub folders: usize,
    /// Of the files, those written without the overwritten blocks.
    pub partial: usize,
    /// Selected entries with nothing to copy (metadata only).
    pub skipped: usize,
    /// Files that could not be written.
    pub failed: usize,
    /// Blocks left as zeros because something else took them.
    pub zero_blocks: u64,
    /// Stopped by the user.
    pub cancelled: bool,
    /// The first error, when some file failed.
    pub first_error: Option<String>,
}

impl App {
    /// Whether the open volume can be searched for deleted files.
    pub fn can_undelete(&self) -> bool {
        self.opened.is_some() && matches!(&self.target, Some(Target::Ext4(_)))
    }

    /// Plans a search of the open volume.
    pub fn undelete_plan(&self) -> Option<UndelPlan> {
        if !self.can_undelete() {
            return None;
        }
        Some(UndelPlan {
            vol: self.opened.clone()?,
            allow_dirty: self.allow_dirty,
        })
    }

    /// Reports the end of a search.
    pub fn finish_undelete_scan(&mut self, result: &FsResult<UndelScan>) {
        match result {
            Ok(s) if s.scan.cancelled => {
                self.push_log(LogKind::Info, self.lang.tr("recover.log_scan_cancel"));
            }
            Ok(s) => {
                let good = s
                    .scan
                    .candidates
                    .iter()
                    .filter(|c| c.state == UndelState::Recoverable)
                    .count();
                crate::applog::info(&format!(
                    "undelete scan: {} found, {} recoverable",
                    s.scan.candidates.len(),
                    good
                ));
                self.push_log(
                    LogKind::Ok,
                    self.say("recover.log_scan_ok", &[&s.scan.candidates.len(), &good]),
                );
            }
            Err(e) => {
                crate::applog::fs_error("undelete scan", e);
                self.push_log(LogKind::Err, self.say("recover.log_scan_err", &[e]));
            }
        }
    }

    /// Reports the end of a copy.
    pub fn finish_undelete_extract(&mut self, dest: &str, result: &FsResult<UndelReport>) {
        match result {
            Ok(r) if r.cancelled => {
                self.push_log(LogKind::Info, self.say("recover.log_extract_cancel", &[&r.files]));
            }
            Ok(r) => {
                crate::applog::info(&format!(
                    "undelete copy: {} files, {} folders, {} partial, {} failed",
                    r.files, r.folders, r.partial, r.failed
                ));
                let kind = if r.failed > 0 { LogKind::Err } else { LogKind::Ok };
                self.push_log(
                    kind,
                    self.say(
                        "recover.log_extract_ok",
                        &[&r.files, &r.folders, &dest, &r.partial, &r.skipped],
                    ),
                );
            }
            Err(e) => {
                crate::applog::fs_error("undelete copy", e);
                self.push_log(LogKind::Err, self.say("recover.log_extract_err", &[e]));
            }
        }
    }
}

/// Searches the volume of `plan` for deleted files, on a handle of its own.
pub fn run_undelete_scan(plan: &UndelPlan, p: &Progress, texts: &UndelTexts) -> FsResult<UndelScan> {
    let target = open_reader(&plan.vol, plan.allow_dirty)?;
    let Target::Ext4(fs) = &target else {
        return Err(FsError::Unsupported(
            "only ext2, ext3 and ext4 volumes can be searched for deleted files".into(),
        ));
    };
    let say = |phase: Phase| {
        if let Some((_, t)) = texts.phases.iter().find(|(ph, _)| *ph == phase) {
            p.set_current(t);
        }
    };
    let mut progress = |step: Step| {
        match step {
            Step::Phase(ph) => say(ph),
            Step::Total(n) => {
                p.total.fetch_add(n, Ordering::Relaxed);
            }
            Step::Done(n) => {
                p.done.fetch_add(n, Ordering::Relaxed);
            }
        }
        !p.cancelled()
    };
    let scan = fs.undelete_scan(&mut progress)?;
    Ok(UndelScan {
        plan: plan.clone(),
        scan,
    })
}

/// The entries to copy for the selection: the selected ones and, for every
/// selected folder, what was found inside it.
fn expand(list: &[UndelCandidate], ids: &[usize]) -> Vec<usize> {
    let folders: HashSet<u32> = ids
        .iter()
        .filter_map(|&i| list.get(i))
        .filter(|c| c.kind == UndelKind::Folder)
        .map(|c| c.ino)
        .collect();
    let by_ino: HashMap<u32, usize> = list
        .iter()
        .enumerate()
        .filter(|(_, c)| c.kind == UndelKind::Folder)
        .map(|(i, c)| (c.ino, i))
        .collect();
    let mut out: Vec<usize> = ids.iter().copied().filter(|&i| i < list.len()).collect();
    if !folders.is_empty() {
        for (i, c) in list.iter().enumerate() {
            let mut up = c.parent;
            for _ in 0..64 {
                if up == 0 {
                    break;
                }
                if folders.contains(&up) {
                    out.push(i);
                    break;
                }
                match by_ino.get(&up) {
                    Some(&j) => up = list[j].parent,
                    None => break,
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The host folder of an entry: the folders above it, under `dest`.
fn host_dir(dest: &str, c: &UndelCandidate, unknown: &str) -> std::path::PathBuf {
    let mut path = std::path::PathBuf::from(dest);
    match &c.dir {
        Some(d) => {
            for part in d.split('/').filter(|s| !s.is_empty()) {
                path.push(host_name(part));
            }
        }
        None => path.push(host_name(unknown)),
    }
    path
}

/// The host name of a recovered file; a partly overwritten one says so
/// before its extension.
fn host_file(c: &UndelCandidate, partial_suffix: &str) -> String {
    let name = host_name(&c.name);
    if c.state != UndelState::Partial {
        return name;
    }
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem}{partial_suffix}.{ext}"),
        _ => format!("{name}{partial_suffix}"),
    }
}

/// Copies the entries `ids` of a search into the host folder `dest`, folders
/// rebuilt as they were. Metadata-only entries have nothing to copy.
pub fn run_undelete_extract(
    scan: &UndelScan,
    ids: &[usize],
    dest: &str,
    p: &Progress,
    texts: &UndelTexts,
) -> FsResult<UndelReport> {
    let target = open_reader(&scan.plan.vol, scan.plan.allow_dirty)?;
    let Target::Ext4(fs) = &target else {
        return Err(FsError::Unsupported(
            "only ext2, ext3 and ext4 volumes can be searched for deleted files".into(),
        ));
    };
    let list = &scan.scan.candidates;
    let picked = expand(list, ids);
    let copy: Vec<&UndelCandidate> = picked
        .iter()
        .map(|&i| &list[i])
        .filter(|c| c.kind == UndelKind::File && c.state != UndelState::MetadataOnly)
        .collect();
    p.total
        .fetch_add(copy.iter().map(|c| c.size).sum::<u64>(), Ordering::Relaxed);
    p.files_total.fetch_add(copy.len() as u64, Ordering::Relaxed);
    let mut rep = UndelReport::default();
    for &i in &picked {
        let c = &list[i];
        if c.kind == UndelKind::Folder {
            let dir = host_dir(dest, c, &texts.unknown_folder).join(host_name(&c.name));
            match std::fs::create_dir_all(&dir) {
                Ok(()) => rep.folders += 1,
                Err(e) => {
                    rep.failed += 1;
                    rep.first_error.get_or_insert_with(|| e.to_string());
                }
            }
        } else if c.state == UndelState::MetadataOnly {
            rep.skipped += 1;
        }
    }
    for c in copy {
        if p.cancelled() {
            rep.cancelled = true;
            break;
        }
        p.set_current(&c.full_path());
        let dir = host_dir(dest, c, &texts.unknown_folder);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            rep.failed += 1;
            rep.first_error.get_or_insert_with(|| e.to_string());
            continue;
        }
        let path = dir.join(host_file(c, &texts.partial_suffix));
        let (mut file, made) = match create_unique(&path.to_string_lossy()) {
            Ok(x) => x,
            Err(e) => {
                rep.failed += 1;
                rep.first_error.get_or_insert_with(|| e.to_string());
                continue;
            }
        };
        let mut written = 0u64;
        let result = fs.undelete_write(
            c,
            &mut file,
            &|| p.cancelled(),
            &mut |n| {
                written += n;
                p.done.fetch_add(n, Ordering::Relaxed);
            },
        );
        match result {
            Ok(r) if !r.cancelled => {
                // Holes and unread blocks were not written: keep the bar honest.
                p.done.fetch_add(c.size.saturating_sub(written), Ordering::Relaxed);
                if c.mtime != 0 {
                    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::from(c.mtime));
                    let _ = file.set_modified(t);
                }
                drop(file);
                p.files_done.fetch_add(1, Ordering::Relaxed);
                rep.files += 1;
                rep.zero_blocks += r.zero_blocks;
                if c.state == UndelState::Partial {
                    rep.partial += 1;
                }
            }
            Ok(_) => {
                // A partial file must not pass for a good one.
                drop(file);
                let _ = std::fs::remove_file(&made);
                rep.cancelled = true;
                break;
            }
            Err(e) => {
                drop(file);
                let _ = std::fs::remove_file(&made);
                rep.failed += 1;
                rep.first_error.get_or_insert_with(|| e.to_string());
            }
        }
    }
    Ok(rep)
}

/// A time of the inode (seconds since 1970, UTC) as `YYYY-MM-DD HH:MM`;
/// empty for 0 (not known).
pub fn undel_time(secs: u32) -> String {
    if secs == 0 {
        return String::new();
    }
    let days = (secs / 86_400) as i64;
    let rest = secs % 86_400;
    // Civil date from a day count (proleptic Gregorian, days from 1970-01-01).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}", rest / 3_600, rest % 3_600 / 60)
}

#[cfg(test)]
mod time_tests {
    use super::undel_time;

    #[test]
    fn dates() {
        assert_eq!(undel_time(0), "");
        assert_eq!(undel_time(1), "1970-01-01 00:00");
        assert_eq!(undel_time(951_782_400), "2000-02-29 00:00");
        assert_eq!(undel_time(1_700_000_000), "2023-11-14 22:13");
        assert_eq!(undel_time(u32::MAX), "2106-02-07 06:28");
    }
}
