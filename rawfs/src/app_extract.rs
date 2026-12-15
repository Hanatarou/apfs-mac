//! Extracting to the host: sizing a tree, copying it out with progress and
//! cancellation, what a drag out of the window offers, and folder statistics.

use super::*;

pub(super) fn tree_size(
    fs: &dyn FileSystem,
    src: &str,
    e: &Entry,
    depth: u32,
    p: &Progress,
    files: &mut u64,
) -> u64 {
    if p.cancel.load(Ordering::Relaxed) || e.is_symlink || depth > MAX_DEPTH {
        return 0;
    }
    if !e.is_dir {
        *files += 1;
        return e.size;
    }
    let Ok(list) = fs.list(src) else { return 0 };
    list.iter()
        .filter(|c| c.name != "." && c.name != "..")
        .map(|c| tree_size(fs, &join_path(src, &c.name), c, depth + 1, p, files))
        .sum()
}

/// Recursive extraction from the volume to the host (symlinks are skipped).
pub(super) fn extract_rec(
    fs: &dyn FileSystem,
    src: &str,
    entry: &Entry,
    dest: &str,
    depth: u32,
    p: &Progress,
    r: &mut ExtractReport,
) -> FsResult<()> {
    if p.cancel.load(Ordering::Relaxed) {
        r.cancelled = true;
        return Ok(());
    }
    if entry.is_symlink || depth > MAX_DEPTH {
        r.skipped += 1;
        return Ok(());
    }
    if entry.is_dir {
        std::fs::create_dir_all(dest).map_err(FsError::Io)?;
        for e in fs.list(src)? {
            if e.name == "." || e.name == ".." {
                continue;
            }
            let child = join_path(src, &e.name);
            let to = std::path::Path::new(dest).join(host_name(&e.name));
            extract_rec(fs, &child, &e, &to.to_string_lossy(), depth + 1, p, r)?;
            if r.cancelled {
                break;
            }
        }
        return Ok(());
    }
    use std::io::Write;
    p.set_current(src);
    let (mut out, path) = create_unique(dest).map_err(FsError::Io)?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut off = 0u64;
    let copied = loop {
        if p.cancel.load(Ordering::Relaxed) {
            r.cancelled = true;
            break Ok(());
        }
        match fs.read_file(src, off, &mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if let Err(e) = out.write_all(&buf[..n]) {
                    break Err(FsError::Io(e));
                }
                off += n as u64;
                p.done.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(e) => break Err(e),
        }
    };
    drop(out);
    if r.cancelled || copied.is_err() {
        // A partial file must not pass for a good one.
        let _ = std::fs::remove_file(path);
    } else {
        r.files += 1;
        p.files_done.fetch_add(1, Ordering::Relaxed);
    }
    copied
}

/// One file or folder offered to the host by a drag.
#[derive(Debug, Clone)]
pub struct DragItem {
    /// Path below the drop target, with `\\` between the parts.
    pub name: String,
    /// Path in the volume.
    pub src: String,
    /// A folder (it has no content).
    pub is_dir: bool,
    /// Bytes of a file.
    pub size: u64,
}

/// The longest relative name the shell accepts, in UTF-16 units.
const DRAG_NAME_MAX: usize = 259;

/// The entries being dragged. Nothing is read from the volume until the drop
/// target asks, and nothing is copied to a temporary place.
pub struct DragSource {
    pub(super) vol: OpenedVolume,
    pub(super) allow_dirty: bool,
    pub(super) roots: Vec<(String, Entry)>,
    pub(super) reader: Option<Target>,
}

impl DragSource {
    fn reader(&mut self) -> FsResult<&dyn FileSystem> {
        if self.reader.is_none() {
            self.reader = Some(open_reader(&self.vol, self.allow_dirty)?);
        }
        match &self.reader {
            Some(t) => Ok(t.as_fs()),
            None => Err(FsError::NotFound(self.vol.path.clone())),
        }
    }

    /// Everything below the dragged entries, folders before their content,
    /// and the number of entries left out (symbolic links, folders too deep,
    /// names too long for the host).
    pub fn list(&mut self) -> FsResult<(Vec<DragItem>, usize)> {
        let mut stack: Vec<(String, Entry, String, u32)> = Vec::new();
        let mut taken = HashSet::new();
        for (src, entry) in self.roots.iter().rev() {
            let name = unique_name(&mut taken, "", &entry.name);
            stack.push((src.clone(), entry.clone(), name, 0));
        }
        let fs = self.reader()?;
        let mut out = Vec::new();
        let mut skipped = 0;
        while let Some((src, entry, name, depth)) = stack.pop() {
            if entry.is_symlink || depth > MAX_DEPTH || name.encode_utf16().count() > DRAG_NAME_MAX
            {
                skipped += 1;
                continue;
            }
            if entry.is_dir {
                let mut taken = HashSet::new();
                let children: Vec<_> = fs
                    .list(&src)?
                    .into_iter()
                    .filter(|c| c.name != "." && c.name != "..")
                    .map(|c| {
                        let to = unique_name(&mut taken, &name, &c.name);
                        (join_path(&src, &c.name), c, to, depth + 1)
                    })
                    .collect();
                stack.extend(children.into_iter().rev());
            }
            out.push(DragItem {
                size: if entry.is_dir { 0 } else { entry.size },
                is_dir: entry.is_dir,
                name,
                src,
            });
        }
        Ok((out, skipped))
    }

    /// Reads part of a file of the list (0 = end of the file).
    pub fn read(&mut self, src: &str, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
        self.reader()?.read_file(src, offset, buf)
    }
}

/// `name` made safe for the host and different, ignoring case, from the names
/// already taken in the same folder.
pub(super) fn unique_name(taken: &mut HashSet<String>, folder: &str, name: &str) -> String {
    let safe = host_name(name);
    let (stem, ext) = match safe.rfind('.') {
        Some(i) if i > 0 => safe.split_at(i),
        _ => (safe.as_str(), ""),
    };
    let mut candidate = safe.clone();
    let mut n = 1u32;
    while !taken.insert(candidate.to_lowercase()) {
        n += 1;
        candidate = format!("{stem} ({n}){ext}");
    }
    if folder.is_empty() {
        candidate
    } else {
        format!("{folder}\\{candidate}")
    }
}

/// What a folder holds, all levels below it.
#[derive(Debug, Default, Clone, Copy)]
pub struct DirStat {
    /// Files (symbolic links included).
    pub files: u64,
    /// Folders.
    pub dirs: u64,
    /// Sum of the file sizes.
    pub bytes: u64,
    /// The count stopped early: the numbers are minimums.
    pub partial: bool,
}

/// Entries counted per folder before giving up, to bound the cost.
const STAT_LIMIT: u64 = 200_000;

/// Counts each folder of `paths` on its own handle, handing the results to
/// `report` one by one. Stops as soon as `stop` returns true.
pub fn dir_stats(
    vol: &OpenedVolume,
    allow_dirty: bool,
    paths: &[String],
    stop: &dyn Fn() -> bool,
    report: &mut dyn FnMut(&str, DirStat),
) -> FsResult<()> {
    let target = open_reader(vol, allow_dirty)?;
    let fs = target.as_fs();
    for root in paths {
        let mut st = DirStat::default();
        let mut stack = vec![(root.clone(), 0u32)];
        while let Some((dir, depth)) = stack.pop() {
            if stop() {
                return Ok(());
            }
            if st.files + st.dirs >= STAT_LIMIT || depth > MAX_DEPTH {
                st.partial = true;
                break;
            }
            let Ok(list) = fs.list(&dir) else {
                st.partial = true;
                continue;
            };
            for e in list {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                if e.is_dir && !e.is_symlink {
                    st.dirs += 1;
                    stack.push((join_path(&dir, &e.name), depth + 1));
                } else {
                    st.files += 1;
                    if !e.is_symlink {
                        st.bytes += e.size;
                    }
                }
            }
        }
        report(root, st);
    }
    Ok(())
}

/// Runs a planned extraction on its own read-only handle, so the application
/// state stays free while it runs.
pub fn run_extract(plan: &ExtractPlan, p: &Progress) -> FsResult<ExtractReport> {
    let target = open_reader(&plan.vol, plan.allow_dirty)?;
    let fs = target.as_fs();
    // Added to what the progress already holds.
    let mut files = 0;
    let bytes = tree_size(fs, &plan.src, &plan.entry, 0, p, &mut files);
    p.total.fetch_add(bytes, Ordering::Relaxed);
    p.files_total.fetch_add(files, Ordering::Relaxed);
    let mut r = ExtractReport::default();
    extract_rec(fs, &plan.src, &plan.entry, &plan.dest, 0, p, &mut r)?;
    Ok(r)
}

/// Runs the plans one after the other on their own read-only handles,
/// stopping at the first cancellation or error. One result per plan run.
pub fn run_extracts(plans: &[ExtractPlan], p: &Progress) -> Vec<FsResult<ExtractReport>> {
    let mut out = Vec::new();
    for plan in plans {
        let r = run_extract(plan, p);
        let go_on = matches!(&r, Ok(x) if !x.cancelled);
        out.push(r);
        if !go_on {
            break;
        }
    }
    out
}
