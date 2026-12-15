//! BSD disklabels: the partition table inside a BSD slice of an MBR (types
//! 0xA5 FreeBSD, 0xA6 OpenBSD, 0xA9 NetBSD), inside a FreeBSD GPT slice, or
//! covering a whole disk ("dedicated"), where the label sits at sector 1.
//!
//! Layout (little endian, `struct disklabel`): magic 0x82564557 at byte 0 and
//! again at 132, sector size u32 at 36, partition count u16 at 138, entries
//! of 16 bytes from byte 148: size u32, offset u32 (in sectors), fsize u32,
//! fstype u8, frag u8, cpg u16. Partition `c` (index 2) is the whole slice.
//! FreeBSD writes offsets counted from the start of the disk, other systems
//! may count from the start of the slice, so both readings are tried and the
//! one where a filesystem is found wins.

use super::{DiskSource, Partition, le16, le32, probe_fs_at};

const MAGIC: u32 = 0x8256_4557;
/// The most entries a label may hold (OpenBSD and NetBSD use 16).
const MAX_PARTS: usize = 16;

/// A partition of a label.
struct Entry {
    index: usize,
    sectors: u64,
    offset: u64,
    fstype: u8,
}

/// The label that starts at byte `at` of the source: (sector size, entries).
fn read_label(src: &dyn DiskSource, at: u64) -> Option<(u64, Vec<Entry>)> {
    let mut b = vec![0u8; 148 + 16 * MAX_PARTS];
    if src.read_at(at, &mut b).ok()? < 148 + 16 {
        return None;
    }
    if le32(&b, 0) != MAGIC || le32(&b, 132) != MAGIC {
        return None;
    }
    let count = le16(&b, 138) as usize;
    if count == 0 || count > MAX_PARTS {
        return None;
    }
    let ss = u64::from(le32(&b, 36));
    let ss = if ss.is_power_of_two() && (512..=65536).contains(&ss) {
        ss
    } else {
        512
    };
    let mut out = Vec::new();
    for i in 0..count {
        let e = &b[148 + 16 * i..148 + 16 * i + 16];
        let (sectors, offset, fstype) = (u64::from(le32(e, 0)), u64::from(le32(e, 4)), e[12]);
        // 'c' spans the slice; unused entries have no type.
        if i == 2 || sectors == 0 || fstype == 0 {
            continue;
        }
        out.push(Entry {
            index: i,
            sectors,
            offset,
            fstype,
        });
    }
    Some((ss, out))
}

fn fstype_name(t: u8) -> &'static str {
    match t {
        1 => "swap",
        7 => "4.2BSD (UFS)",
        8 => "MS-DOS",
        9 => "4.4LFS",
        11 => "HPFS",
        12 => "ISO9660",
        13 => "boot",
        14 => "vinum",
        15 => "raid",
        27 => "ZFS",
        _ => "other",
    }
}

/// Adds the partitions of the label found at sector 1 of the area that
/// starts at byte `start` and is `size` bytes long (`size` 0 = unknown).
/// Returns how many were added.
pub(super) fn add_label_partitions(
    src: &dyn DiskSource,
    start: u64,
    size: u64,
    idx: &mut usize,
    out: &mut Vec<Partition>,
) -> usize {
    let Some((ss, entries)) = read_label(src, start + 512) else {
        return 0;
    };
    let end = if size == 0 {
        src.size().unwrap_or(u64::MAX)
    } else {
        start + size
    };
    let mut added = 0;
    for e in entries {
        let len = e.sectors * ss;
        let absolute = e.offset * ss;
        let relative = start + absolute;
        let fits = |at: u64| at >= start && at.saturating_add(len) <= end.max(start + len);
        // Absolute (FreeBSD) first; the other reading when only it holds a
        // filesystem or the absolute one falls outside the area.
        let (at, guess) = {
            let a = fits(absolute).then(|| probe_fs_at(src, absolute)).flatten();
            let r = fits(relative).then(|| probe_fs_at(src, relative)).flatten();
            match (a, r) {
                (Some(g), _) => (absolute, Some(g)),
                (None, Some(g)) => (relative, Some(g)),
                (None, None) if fits(absolute) => (absolute, None),
                (None, None) => (relative, None),
            }
        };
        *idx += 1;
        added += 1;
        out.push(Partition {
            index: *idx,
            kind: "BSD",
            start_offset: at,
            size_bytes: len,
            type_name: format!(
                "BSD {} ({})",
                fstype_name(e.fstype),
                char::from(b'a' + e.index as u8)
            ),
            name: String::new(),
            fs_guess: guess,
        });
    }
    added
}
