//! Finding the other devices of a volume that spans several (btrfs, ZFS,
//! APFS, XFS with a real-time device, F2FS, an ext4 external journal) and
//! opening the right engine over them.

use super::*;

thread_local! {
    /// Files the user named by hand as parts of a volume that spans several.
    pub(super) static EXTRA: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    /// Set while a volume is opened: devices of the volume are still missing.
    pub(super) static MISSING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn extra_candidates() -> Vec<String> {
    EXTRA.with(|e| e.borrow().clone())
}

/// Where a companion of a volume (external journal, log, container of the
/// same passphrase) may be: like `member_candidates`, but the files of the
/// folder count whatever their extension (a journal is often named
/// differently from the volume it serves).
pub(super) fn companion_candidates(path: &str) -> Vec<String> {
    candidates(path, false, Some(512))
}

/// The source itself, the disks of the machine and the files of its folder
/// (images only): all of them, or only those with its extension, and at most
/// `cap` of them.
fn candidates(path: &str, same_ext: bool, cap: Option<usize>) -> Vec<String> {
    let mut candidates = vec![path.to_string()];
    candidates.extend(extra_candidates());
    candidates.extend(crate::diskenum::list_disks().into_iter().map(|d| d.path));
    if !crate::disk::is_device_path(path) {
        let file = std::path::Path::new(path);
        let folder = file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        if let Ok(list) = std::fs::read_dir(folder) {
            candidates.extend(
                list.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_file() && (!same_ext || p.extension() == file.extension()))
                    .take(cap.unwrap_or(usize::MAX))
                    .filter_map(|p| p.to_str().map(str::to_string)),
            );
        }
    }
    candidates
}

/// Where the other devices of a multi-device volume may be: the source
/// itself, the disks of the machine and the files of the same kind in the
/// same folder (for images).
pub(super) fn member_candidates(path: &str) -> Vec<String> {
    candidates(path, true, None)
}

/// Where the members of a volume inside LUKS containers may be: the
/// containers that opened with the same passphrase. Without LUKS, the usual
/// candidates.
pub(super) fn volume_candidates(path: &str, luks: &Option<LuksKey>) -> Vec<String> {
    match luks {
        Some(k) => {
            let mut v = vec![path.to_string()];
            v.extend(k.siblings.iter().map(|s| s.path.clone()));
            v
        }
        None => member_candidates(path),
    }
}

/// Where a volume can start on a device: the device itself and each of its
/// partitions.
fn scan_offsets(src: &dyn crate::disk::DiskSource) -> Vec<u64> {
    std::iter::once(0)
        .chain(
            crate::disk::gpt::scan_partitions(src)
                .into_iter()
                .map(|p| p.start_offset),
        )
        .collect()
}

/// Walks the candidates of `path` (see `volume_candidates`). `visit` is
/// called with `Some(offset)` for every place a volume can start on a
/// candidate, and once with `None` after the last of a candidate; the
/// answer to that call tells whether the search is complete.
fn scan_members(
    path: &str,
    luks: &Option<LuksKey>,
    mut visit: impl FnMut(&str, &dyn crate::disk::DiskSource, Option<u64>) -> bool,
) {
    for candidate in volume_candidates(path, luks) {
        let Ok(src) = open_volume_source(&candidate, false, luks) else {
            continue;
        };
        for offset in scan_offsets(&*src) {
            visit(&candidate, &*src, Some(offset));
        }
        if visit(&candidate, &*src, None) {
            break;
        }
    }
}

/// The devices of the ZFS pool found at `base` of `path`: itself and, when
/// the pool spans several (mirrors, stripes, raidz), those of the same pool
/// found on the disks, partitions and image files around.
pub(super) fn zfs_members(path: &str, base: u64, luks: &Option<LuksKey>) -> Vec<(String, u64)> {
    let mut members = vec![(path.to_string(), base)];
    let Some(first) = open_volume_source(path, false, luks)
        .ok()
        .and_then(|s| crate::fs_zfs::identify(&*s, base))
        .filter(|m| m.siblings.len() > 1 || m.top_count > 1)
    else {
        return members;
    };
    let mut found = vec![first.guid];
    let mut needed: HashSet<u64> = first.siblings.iter().copied().collect();
    let mut groups = vec![first.siblings.clone()];
    let complete = |found: &[u64], needed: &HashSet<u64>, groups: &[Vec<u64>]| {
        needed.iter().all(|g| found.contains(g)) && groups.len() as u64 >= first.top_count
    };
    scan_members(path, luks, |candidate, src, offset| {
        let Some(offset) = offset else {
            return complete(&found, &needed, &groups);
        };
        let Some(m) = crate::fs_zfs::identify(src, offset) else {
            return false;
        };
        if m.pool_guid != first.pool_guid || found.contains(&m.guid) {
            return false;
        }
        found.push(m.guid);
        members.push((candidate.to_string(), offset));
        needed.extend(m.siblings.iter().copied());
        if !groups.contains(&m.siblings) {
            groups.push(m.siblings);
        }
        false
    });
    MISSING.with(|m| m.set(!complete(&found, &needed, &groups)));
    members
}

/// The other devices of a volume, among `path` and its candidates: the
/// (path, offset) of every one for which `is_member` holds (offsets: the
/// whole device and each partition).
pub(super) fn find_companions(
    path: &str,
    luks: &Option<LuksKey>,
    mut is_member: impl FnMut(&dyn crate::disk::DiskSource, u64) -> bool,
) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let candidates = match luks {
        Some(_) => volume_candidates(path, luks),
        None => companion_candidates(path),
    };
    for cand in candidates {
        if cand == path {
            continue;
        }
        let Ok(src) = open_volume_source(&cand, false, luks) else { continue };
        for off in scan_offsets(&*src) {
            if is_member(&*src, off) {
                out.push((cand.clone(), off));
                return out;
            }
        }
    }
    out
}

/// The device holding the external journal of the ext2/3/4 volume at `base`
/// of `path`, if the volume has one.
pub(super) fn ext4_journal_device(path: &str, base: u64, luks: &Option<LuksKey>) -> Option<(String, u64)> {
    let src = open_volume_source(path, false, luks).ok()?;
    let uuid = crate::fs_ext4::external_journal_uuid(&*src, base)?;
    find_companions(path, luks, |s, off| crate::fs_ext4::is_journal_device(s, off, &uuid))
        .into_iter()
        .next()
}

/// The HFS+ volume at `base` of `path` and, when its journal is external, the
/// device that holds the journal (found by the header at the place the
/// journal info block names).
pub(super) fn hfsplus_members(path: &str, base: u64, luks: &Option<LuksKey>) -> Vec<(String, u64)> {
    let mut members = vec![(path.to_string(), base)];
    let Some(src) = open_volume_source(path, false, luks).ok() else { return members };
    if let Some(ext) = crate::fs_hfsplus::external_journal(&*src, base) {
        members.extend(find_companions(path, luks, |s, off| crate::fs_hfsplus::is_journal_device(s, off, &ext)));
    }
    members
}

/// The main device of an APFS container and, for a Fusion container, its
/// tier 2 device (found by the Fusion UUID on the disks and the files of the
/// same folder).
pub(super) fn apfs_members(path: &str, base: u64, luks: &Option<LuksKey>) -> Vec<(String, u64)> {
    let mut members = vec![(path.to_string(), base)];
    let Some(src) = open_volume_source(path, false, luks).ok() else { return members };
    if let Some(uuid) = crate::fs_apfs::fusion_main_uuid(&*src, base) {
        members.extend(find_companions(path, luks, |s, off| crate::fs_apfs::is_fusion_tier2(s, off, &uuid)));
    }
    members
}

/// The data device of an XFS volume and, when its log is external, the
/// device with the log.
pub(super) fn xfs_members(path: &str, base: u64, luks: &Option<LuksKey>, rt: Option<&str>) -> Vec<(String, u64)> {
    let mut members = vec![(path.to_string(), base)];
    let Some(src) = open_volume_source(path, false, luks).ok() else { return members };
    let mut log_found = true;
    if let Some(uuid) = crate::fs_xfs::external_log_uuid(&*src, base) {
        let found = find_companions(path, luks, |s, off| crate::fs_xfs::is_log_of(s, off, &uuid));
        log_found = !found.is_empty();
        members.extend(found);
    }
    // The realtime device is the one the user chose. Without its log the
    // volume cannot be opened in full, so it is not added.
    if let (Some(rt), true) = (rt, log_found) {
        members.push((rt.to_string(), 0));
    }
    members
}

/// Whether a device the user named can be the next device of an F2FS volume
/// that wants `want` bytes of it: a file or disk of about that size (a
/// device much larger or smaller is some other disk).
pub(super) fn f2fs_extra_fits(path: &str, want: Option<u64>) -> bool {
    let Some(want) = want else { return true };
    let Ok(src) = open_volume_source(path, false, &None) else { return false };
    src.size().is_ok_and(|n| n >= want && n - want <= (1 << 20))
}

/// The devices of an F2FS volume that spans several: the first holds the
/// superblock, which names the others (looked for beside it).
pub(super) fn f2fs_members(path: &str, base: u64, luks: &Option<LuksKey>) -> Vec<(String, u64)> {
    let mut members = vec![(path.to_string(), base)];
    let Some(src) = open_volume_source(path, false, luks).ok() else { return members };
    let names = crate::fs_f2fs::device_list(&*src, base);
    if names.len() < 2 {
        return members;
    }
    if luks.is_some() {
        return f2fs_members_in_luks(path, base, luks, &names, &*src);
    }
    let folder = std::path::Path::new(path).parent().map(|p| p.to_path_buf()).unwrap_or_default();
    // Devices the user named by hand stand in for those not beside the first.
    let mut extra = extra_candidates();
    let sizes = crate::fs_f2fs::device_sizes(&*src, base);
    for name in &names[1..] {
        let leaf = name.rsplit(['/', '\\']).next().unwrap_or(name);
        let cand = folder.join(leaf);
        if cand.exists() {
            members.push((cand.to_string_lossy().into_owned(), 0));
        } else if let Some(at) = extra
            .iter()
            .position(|e| e.rsplit(['/', '\\']).next() == Some(leaf))
            .or_else(|| (!extra.is_empty()).then_some(0))
            .filter(|&at| f2fs_extra_fits(&extra[at], sizes.get(members.len()).copied()))
        {
            members.push((extra.remove(at), 0));
        } else {
            // A device that cannot be found: the volume opens as it is, the
            // engine says it spans several and the app asks for the device.
            MISSING.with(|m| m.set(true));
            return vec![(path.to_string(), base)];
        }
    }
    members
}

/// The devices of an F2FS volume whose devices are LUKS containers: the
/// container's file name says nothing, so each device after the first is the
/// container (of the same passphrase) whose file has the name the superblock
/// gives or, failing that, whose decrypted size is the device's (the
/// superblock's length, plus up to the alignment mkfs leaves).
pub(super) fn f2fs_members_in_luks(
    path: &str,
    base: u64,
    luks: &Option<LuksKey>,
    names: &[String],
    first: &dyn crate::disk::DiskSource,
) -> Vec<(String, u64)> {
    let alone = vec![(path.to_string(), base)];
    let sizes = crate::fs_f2fs::device_sizes(first, base);
    let mut pool: Vec<String> = volume_candidates(path, luks).into_iter().filter(|c| c != path).collect();
    pool.sort();
    for e in extra_candidates() {
        if e != path && !pool.contains(&e) {
            pool.push(e);
        }
    }
    let leaf = |s: &str| s.rsplit(['/', '\\']).next().unwrap_or(s).to_string();
    let mut members = alone.clone();
    for (i, name) in names.iter().enumerate().skip(1) {
        let want = sizes.get(i).copied().unwrap_or(0);
        let by_name = pool.iter().position(|c| leaf(c) == leaf(name));
        // By size only when one container fits: two of the same size cannot
        // be told apart (the devices after the first carry no header).
        let by_size = || {
            let fits: Vec<usize> = (0..pool.len())
                .filter(|&k| {
                    open_volume_source(&pool[k], false, luks)
                        .ok()
                        .and_then(|s| s.size().ok())
                        .is_some_and(|n| n >= want && n < want + (4 << 20))
                })
                .collect();
            (fits.len() == 1).then(|| fits[0])
        };
        match by_name.or_else(by_size) {
            Some(at) => members.push((pool.remove(at), 0)),
            None => {
                MISSING.with(|m| m.set(true));
                return alone;
            }
        }
    }
    members
}

/// Before a member device is opened for writing: the Windows volumes on its
/// partition are locked (those of the main device already were). Inside a LUKS
/// container the offsets are not the device's, and the container was locked.
fn lock_member(path: &str, base: u64, writable: bool, luks: &Option<LuksKey>) -> FsResult<()> {
    if writable && luks.is_none() {
        crate::volume_lock::acquire_member(path, base).map_err(|e| FsError::Io(e.into_io()))?;
    }
    Ok(())
}

/// Opens an F2FS volume over several devices, or an XFS volume with its
/// log on another.
pub(super) fn open_members_engine(
    kind: &str,
    members: &[(String, u64)],
    writable: bool,
    luks: &Option<LuksKey>,
) -> FsResult<Box<dyn Engine>> {
    let mut sources: Vec<(Box<dyn crate::disk::DiskSource>, u64)> = Vec::new();
    for (p, b) in members {
        lock_member(p, *b, writable, luks)?;
        sources.push((open_volume_source(p, writable, luks).map_err(FsError::Io)?, *b));
    }
    match kind {
        "f2fs" => crate::fs_f2fs::open_devices(sources, writable),
        "hfsplus" if sources.len() == 2 => {
            let mut it = sources.into_iter();
            let (main, base) = it.next().ok_or_else(|| FsError::BadImage("no volume device".into()))?;
            crate::fs_hfsplus::open_with_journal(main, base, it.next(), writable)
        }
        "apfs" if sources.len() == 2 => {
            let mut it = sources.into_iter();
            let (main, base) = it.next().ok_or_else(|| FsError::BadImage("no main device".into()))?;
            let (t2, t2base) = it.next().ok_or_else(|| FsError::BadImage("no tier 2 device".into()))?;
            crate::fs_apfs::open_fusion(main, base, t2, t2base, writable)
        }
        "xfs" if sources.len() >= 2 => {
            let mut it = sources.into_iter();
            let (data, base) = it.next().ok_or_else(|| FsError::BadImage("no data device".into()))?;
            // The members after the data device: the log when the volume's
            // log is external, then the realtime device.
            let log = if crate::fs_xfs::external_log_uuid(&*data, base).is_some() { it.next() } else { None };
            let rt = it.next();
            crate::fs_xfs::open_with_devices_dev(data, base, log, rt, writable)
        }
        _ => Err(FsError::BadImage(kind.to_string())),
    }
}

/// Opens a ZFS pool from all its devices.
pub(super) fn open_zfs_devices(
    members: &[(String, u64)],
    writable: bool,
    luks: &Option<LuksKey>,
) -> FsResult<Box<dyn Engine>> {
    let mut sources: Vec<(Box<dyn crate::disk::DiskSource>, u64)> = Vec::new();
    for (path, base) in members {
        lock_member(path, *base, writable, luks)?;
        let src = open_volume_source(path, writable, luks);
        sources.push((src.map_err(FsError::Io)?, *base));
    }
    crate::fs_zfs::open_members(sources, writable)
}

/// The devices of the btrfs volume found at `base` of `path`: itself and,
/// when the volume spans several, those found on the disks, partitions and
/// image files around.
pub(super) fn btrfs_members(path: &str, base: u64, luks: &Option<LuksKey>) -> Vec<(String, u64)> {
    let mut members = vec![(path.to_string(), base)];
    let Some(first) = open_volume_source(path, false, luks)
        .ok()
        .and_then(|s| crate::fs_btrfs::identify(&*s, base))
        .filter(|m| m.devices > 1)
    else {
        return members;
    };
    let mut found = vec![first.device];
    scan_members(path, luks, |candidate, src, offset| {
        let Some(offset) = offset else {
            return found.len() as u64 >= first.devices;
        };
        if let Some(m) = crate::fs_btrfs::identify(src, offset)
            && m.fsid == first.fsid
            && !found.contains(&m.device)
        {
            found.push(m.device);
            members.push((candidate.to_string(), offset));
        }
        false
    });
    MISSING.with(|m| m.set((found.len() as u64) < first.devices));
    members
}

pub(super) fn open_btrfs_devices(
    members: &[(String, u64)],
    writable: bool,
    luks: &Option<LuksKey>,
) -> FsResult<BtrfsFs> {
    let mut sources: Vec<(Box<dyn crate::disk::DiskSource>, u64)> = Vec::new();
    for (path, base) in members {
        lock_member(path, *base, writable, luks)?;
        let src = open_volume_source(path, writable, luks);
        sources.push((src.map_err(FsError::Io)?, *base));
    }
    BtrfsFs::open_devices(sources, &crate::fs_btrfs::OpenOptions { writable })
}

/// A second, read-only handle on the open volume, for work that must not hold
/// the application state.
pub(super) fn open_reader(vol: &OpenedVolume, allow_dirty: bool) -> FsResult<Target> {
    let mut target = if vol.btrfs {
        Target::Btrfs(Box::new(open_btrfs_devices(&vol.members, false, &vol.luks)?))
    } else if VolumeKind::of(Some(&vol.kind)) == VolumeKind::Zfs && vol.members.len() > 1 {
        Target::Other(open_zfs_devices(&vol.members, false, &vol.luks)?)
    } else if vol.members.len() > 1
        && matches!(VolumeKind::of(Some(&vol.kind)), VolumeKind::F2fs | VolumeKind::Xfs | VolumeKind::Hfsplus)
    {
        Target::Other(open_members_engine(&vol.kind, &vol.members, false, &vol.luks)?)
    } else if !vol.kind.is_empty() {
        let src = open_volume_source(&vol.path, false, &vol.luks).map_err(FsError::Io)?;
        match crate::fs_engine::open(&vol.kind, src, vol.base, false) {
            Some(fs) => Target::Other(fs?),
            None => return Err(FsError::BadImage(vol.kind.clone())),
        }
    } else {
        let src = open_volume_source(&vol.path, false, &vol.luks).map_err(FsError::Io)?;
        let opts = Ext4OpenOptions {
            allow_dirty,
            writable: false,
        };
        let journal = match vol.journal() {
            Some((jp, jbase)) => Some((open_volume_source(jp, false, &vol.luks).map_err(FsError::Io)?, *jbase)),
            None => None,
        };
        Target::Ext4(Box::new(Ext4Fs::open_with_journal(src, vol.base, journal, &opts)?))
    };
    for (part, secret) in vol.keys.iter() {
        // A part that no longer unlocks stays locked.
        let _ = target.unlock(part, secret);
    }
    Ok(target)
}
