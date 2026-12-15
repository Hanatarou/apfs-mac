//! GPT and MBR partition tables, read in user mode (no IOCTLs).

use super::{DiskSource, le16, le32, le64};
use super::probe::{probe_fs_at, probe_fs_in};

#[path = "disk_bsd.rs"]
mod bsd;

/// A partition discovered on the source.
#[derive(Debug, Clone)]
pub struct Partition {
    /// 1-based index (order in the table).
    pub index: usize,
    /// "GPT" or "MBR".
    pub kind: &'static str,
    /// Absolute offset of the start of the partition, in bytes.
    pub start_offset: u64,
    pub size_bytes: u64,
    /// Type description ("Linux filesystem", "EFI System", ...).
    pub type_name: String,
    /// Partition name (GPT) or empty.
    pub name: String,
    /// Filesystem detected by signature, if possible.
    pub fs_guess: Option<String>,
}

/// Scans GPT (512 and 4096 bytes per sector) and then MBR.
/// Returns a list (empty if no table is found).
pub fn scan_partitions(src: &dyn DiskSource) -> Vec<Partition> {
    for ss in [512u64, 4096] {
        if let Some(v) = scan_gpt(src, ss) {
            return v;
        }
    }
    // Read once: a table with no partitions is also what comes back at the end.
    let mbr = scan_mbr(src, 512);
    if let Some(v) = mbr.as_ref().filter(|v| !v.is_empty()) {
        return v.clone();
    }
    // A disk that is one BSD label ("dedicated", no MBR).
    let (mut idx, mut out) = (0, Vec::new());
    if bsd::add_label_partitions(src, 0, 0, &mut idx, &mut out) > 0 {
        return out;
    }
    mbr.unwrap_or_default()
}

/// Formats a little-endian GUID (as stored in the GPT) in canonical form.
fn guid_str(b: &[u8]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{}",
        le32(b, 0),
        le16(b, 4),
        le16(b, 6),
        b[8],
        b[9],
        b[10..16]
            .iter()
            .map(|x| format!("{:02X}", x))
            .collect::<String>()
    )
}

fn gpt_type_name(guid: &str) -> String {
    match guid {
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux filesystem",
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Linux swap",
        "E6D6D379-F507-44C2-A23C-238F2A3DF928" => "Linux LVM",
        "A19D880F-05FC-4D3B-A006-743F0F84911E" => "Linux RAID",
        "933AC7E1-2EB4-4F13-B844-0E14E2AEF915" => "Linux /home",
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI System",
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Microsoft basic data",
        "E3C9E316-0C5F-4DB3-8238-4DE17C0AB8A6" => "Microsoft reserved",
        "516E7CB4-6ECF-11D6-8FF8-00022D09712B" => "FreeBSD disklabel",
        "516E7CB5-6ECF-11D6-8FF8-00022D09712B" => "FreeBSD swap",
        "516E7CB6-6ECF-11D6-8FF8-00022D09712B" => "FreeBSD UFS",
        "516E7CBA-6ECF-11D6-8FF8-00022D09712B" => "FreeBSD ZFS",
        "516E7CB8-6ECF-11D6-8FF8-00022D09712B" => "FreeBSD Vinum",
        _ => "unknown",
    }
    .to_string()
}

fn mbr_type_name(t: u8) -> String {
    match t {
        0x83 => "Linux",
        0x82 => "Linux swap",
        0x07 => "NTFS/exFAT",
        0x0B => "FAT32",
        0x0C => "FAT32 LBA",
        0x0E => "FAT16 LBA",
        0x06 => "FAT16",
        0x01 => "FAT12",
        0xEE => "GPT protective",
        0x05 | 0x0F => "extended",
        0xA5 => "FreeBSD slice",
        0xA6 => "OpenBSD slice",
        0xA9 => "NetBSD slice",
        _ => "other",
    }
    .to_string()
}

fn scan_gpt(src: &dyn DiskSource, ss: u64) -> Option<Vec<Partition>> {
    let mut head = vec![0u8; (ss * 2) as usize];
    if src.read_at(0, &mut head).ok()? < head.len() {
        return None;
    }
    // MBR signature at the end of sector 0 and "EFI PART" at the start of sector 1.
    if le16(&head, (ss - 2) as usize) != 0xAA55 {
        return None;
    }
    let h = ss as usize;
    if &head[h..h + 8] != b"EFI PART" {
        return None;
    }
    let entries_lba = le64(&head, h + 0x48);
    let count = le32(&head, h + 0x50) as usize;
    let esz = le32(&head, h + 0x54) as usize;
    if count == 0 || count > 256 || esz < 64 || esz > 512 {
        return None;
    }
    let mut table = vec![0u8; count * esz];
    let table_off = entries_lba * ss;
    if table_off.saturating_add(table.len() as u64) > src.size().ok()? {
        return None;
    }
    if src.read_at(table_off, &mut table).ok()? < table.len() {
        return None;
    }
    let mut out = Vec::new();
    let mut idx = 0usize;
    for i in 0..count {
        let e = &table[i * esz..(i + 1) * esz];
        let mut zero = true;
        for b in &e[..16] {
            if *b != 0 {
                zero = false;
                break;
            }
        }
        if zero {
            continue;
        }
        idx += 1;
        let first = le64(e, 32);
        let last = le64(e, 40);
        if last < first {
            continue;
        }
        // Name in UTF-16LE, 36 units.
        let mut name = String::new();
        for j in 0..36 {
            let u = le16(e, 56 + j * 2);
            if u == 0 {
                break;
            }
            name.push(char::from_u32(u as u32).unwrap_or('\u{FFFD}'));
        }
        let start_offset = first * ss;
        let size_bytes = (last - first + 1) * ss;
        let fs_guess = probe_fs_in(src, start_offset, Some(size_bytes));
        let type_name = gpt_type_name(&guid_str(&e[..16]));
        out.push(Partition {
            index: idx,
            kind: "GPT",
            start_offset,
            size_bytes,
            type_name: type_name.clone(),
            name,
            fs_guess,
        });
        if type_name == "FreeBSD disklabel" {
            bsd::add_label_partitions(src, start_offset, size_bytes, &mut idx, &mut out);
        }
    }
    Some(out)
}

fn scan_mbr(src: &dyn DiskSource, ss: u64) -> Option<Vec<Partition>> {
    let mut s0 = vec![0u8; 512];
    if src.read_at(0, &mut s0).ok()? < 512 {
        return None;
    }
    if le16(&s0, 510) != 0xAA55 {
        return None;
    }
    let mut out = Vec::new();
    let mut idx = 0usize;
    let mut extended: Option<u64> = None;
    for i in 0..4 {
        let e = &s0[446 + i * 16..446 + (i + 1) * 16];
        let t = e[4];
        if t == 0x00 {
            continue;
        }
        if t == 0x05 || t == 0x0F || t == 0x85 {
            // Only the first extended partition holds the chain of logicals.
            if extended.is_none() && le32(e, 8) != 0 {
                extended = Some(le32(e, 8) as u64);
            }
            continue;
        }
        idx += 1;
        let lba = le32(e, 8) as u64;
        let sectors = le32(e, 12) as u64;
        let start_offset = lba * ss;
        let fs_guess = probe_fs_in(src, start_offset, Some(sectors * ss));
        out.push(Partition {
            index: idx,
            kind: "MBR",
            start_offset,
            size_bytes: sectors * ss,
            type_name: mbr_type_name(t),
            name: String::new(),
            fs_guess,
        });
        // A BSD slice holds its own partition table.
        if matches!(t, 0xA5 | 0xA6 | 0xA9) {
            let slice = out.len() - 1;
            if bsd::add_label_partitions(src, start_offset, sectors * ss, &mut idx, &mut out) > 0 {
                // The slice is a container: its first byte is the start of
                // partition "a", not a volume of its own.
                out[slice].fs_guess = None;
            }
        }
    }
    if let Some(first) = extended {
        scan_logical(src, ss, first, &mut idx, &mut out);
    }
    Some(out)
}

/// Follows the chain of extended boot records: each one describes one
/// logical partition (relative to its own sector) and links to the next
/// (relative to the start of the extended partition). The chain is cut at a
/// repeated link and at a sane length, so a damaged table cannot loop.
fn scan_logical(
    src: &dyn DiskSource,
    ss: u64,
    first: u64,
    idx: &mut usize,
    out: &mut Vec<Partition>,
) {
    let mut at = first;
    let mut seen: Vec<u64> = Vec::new();
    while seen.len() < 128 && !seen.contains(&at) {
        seen.push(at);
        let mut sec = vec![0u8; 512];
        match src.read_at(at * ss, &mut sec) {
            Ok(n) if n == 512 => {}
            _ => return,
        }
        if le16(&sec, 510) != 0xAA55 {
            return;
        }
        let e = &sec[446..462];
        let t = e[4];
        let sectors = le32(e, 12) as u64;
        if t != 0x00 && t != 0x05 && t != 0x0F && t != 0x85 && sectors > 0 {
            let lba = at + le32(e, 8) as u64;
            *idx += 1;
            let start_offset = lba * ss;
            out.push(Partition {
                index: *idx,
                kind: "MBR",
                start_offset,
                size_bytes: sectors * ss,
                type_name: mbr_type_name(t),
                name: String::new(),
                fs_guess: probe_fs_in(src, start_offset, Some(sectors * ss)),
            });
        }
        let link = &sec[462..478];
        let lt = link[4];
        let rel = le32(link, 8) as u64;
        if !(lt == 0x05 || lt == 0x0F || lt == 0x85) || rel == 0 {
            return;
        }
        at = first + rel;
    }
}
