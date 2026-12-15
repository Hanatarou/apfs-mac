//! Names of deleted files, from directory blocks. Unlinking an entry does not
//! erase it: the kernel (and e2fsprogs) add its length to the record before
//! it, so the bytes of the dead entry stay in the slack of that record, with
//! the inode number, the name and the type. An entry that was first in its
//! block only has its inode number zeroed. This walks the records of a
//! block and the slack behind each of them.

use crate::fs_ext4::util::{le16, le32};

/// One directory entry read from a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DirRec {
    /// Inode (0 for a first entry whose number was zeroed).
    pub ino: u32,
    pub name: Vec<u8>,
    pub ftype: u8,
    /// Found in slack space (or zeroed): no longer linked.
    pub dead: bool,
}

/// What the entries of a block must satisfy.
#[derive(Clone, Copy)]
pub(super) struct Rules {
    pub inodes_count: u32,
    pub first_ino: u32,
    /// The volume has the `filetype` feature.
    pub filetype: bool,
    /// Names are ciphertext: any bytes but NUL and '/'.
    pub raw_names: bool,
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// The length of a record as the kernel decodes it (blocks of 64 KiB and
/// more store it folded).
fn rec_len(raw: u16, bs: usize) -> usize {
    if bs < 65536 {
        return usize::from(raw);
    }
    if raw == 0 || raw == 65535 {
        return bs;
    }
    (usize::from(raw) & 65532) | ((usize::from(raw) & 3) << 16)
}

fn name_ok(name: &[u8], rules: &Rules) -> bool {
    if name.is_empty() || name.contains(&0) || name.contains(&b'/') {
        return false;
    }
    if rules.raw_names {
        return true;
    }
    match std::str::from_utf8(name) {
        Ok(s) => !s.chars().any(|c| c.is_control()),
        Err(_) => false,
    }
}

/// Tries to read a dead entry at `q`; returns it with its record length.
fn dead_at(b: &[u8], q: usize, to: usize, bs: usize, rules: &Rules) -> Option<(DirRec, usize)> {
    if q + 12 > to || q + 8 > b.len() {
        return None;
    }
    let ino = le32(b, q);
    let rec = rec_len(le16(b, q + 4), bs);
    let nl = usize::from(b[q + 6]);
    let ft = b[q + 7];
    if ino < rules.first_ino || ino > rules.inodes_count || nl == 0 {
        return None;
    }
    if rec < align4(8 + nl) || rec % 4 != 0 || q + rec > to || q + 8 + nl > b.len() {
        return None;
    }
    if (rules.filetype && ft > 7) || (!rules.filetype && ft != 0) {
        return None;
    }
    let name = &b[q + 8..q + 8 + nl];
    if !name_ok(name, rules) {
        return None;
    }
    Some((
        DirRec {
            ino,
            name: name.to_vec(),
            ftype: ft,
            dead: true,
        },
        rec,
    ))
}

/// Dead entries inside `[from, to)`: one after the other, each with the dead
/// entries it swallowed earlier in its own slack. Bytes that do not form an
/// entry are stepped over four at a time, since a newer entry may have
/// overwritten the front of the slack.
fn scan_slack(b: &[u8], from: usize, to: usize, bs: usize, rules: &Rules, depth: u32, out: &mut Vec<DirRec>) {
    let mut q = align4(from);
    while q + 12 <= to {
        if let Some((rec, len)) = dead_at(b, q, to, bs, rules) {
            let used = align4(8 + rec.name.len());
            out.push(rec);
            if depth < 8 && len > used {
                scan_slack(b, q + used, q + len, bs, rules, depth + 1, out);
            }
            q += len;
        } else {
            q += 4;
        }
    }
}

/// Whether the record at 12 is the `..` of an htree root: its slack holds the
/// root's hash information, not entries.
fn is_dx_root_info(b: &[u8], p: usize) -> bool {
    p == 12 && b.len() >= 32 && le32(b, 24) == 0 && b[29] == 8
}

/// Reads the records of `b[start..end]` (a directory block, or one of the
/// parts of an inline directory) and the dead entries behind them.
pub(super) fn scan_region(b: &[u8], start: usize, end: usize, rules: &Rules, out: &mut Vec<DirRec>) {
    let end = end.min(b.len());
    let bs = b.len();
    let mut p = start;
    while p + 8 <= end {
        let ino = le32(b, p);
        let rec = rec_len(le16(b, p + 4), bs);
        let nl = usize::from(b[p + 6]);
        let ft = b[p + 7];
        if rec < 8 || rec % 4 != 0 || p + rec > end {
            break;
        }
        let named = nl > 0 && 8 + nl <= rec && p + 8 + nl <= b.len();
        let used = if named { align4(8 + nl) } else { 8 };
        if named {
            let name = &b[p + 8..p + 8 + nl];
            if ino != 0 && name_ok(name, rules) {
                out.push(DirRec {
                    ino,
                    name: name.to_vec(),
                    ftype: ft,
                    dead: false,
                });
            } else if ino == 0 && name_ok(name, rules) {
                // The first entry of a block, unlinked: the number is gone.
                out.push(DirRec {
                    ino: 0,
                    name: name.to_vec(),
                    ftype: ft,
                    dead: true,
                });
            }
        }
        // The empty records of a tail checksum or of an htree node have
        // nothing behind them.
        let hollow = ino == 0 && nl == 0;
        let dx = nl == 2 && b.get(p + 8..p + 10) == Some(b"..") && is_dx_root_info(b, p);
        if !hollow && !dx && rec > used {
            scan_slack(b, p + used, p + rec, bs, rules, 0, out);
        }
        p += rec;
    }
}

/// Whether `b` is a whole directory block: records that chain exactly to the
/// end (or to the 12-byte checksum tail), not an htree interior node.
pub(super) fn looks_like_dir_block(b: &[u8]) -> bool {
    let bs = b.len();
    if bs < 24 {
        return false;
    }
    let mut p = 0usize;
    let mut named = 0u32;
    while p + 8 <= bs {
        let ino = le32(b, p);
        let rec = rec_len(le16(b, p + 4), bs);
        let nl = usize::from(b[p + 6]);
        if rec < 8 || rec % 4 != 0 || p + rec > bs || (nl > 0 && 8 + nl > rec) {
            return false;
        }
        if p == 0 && ino == 0 && nl == 0 && rec == bs {
            return false; // an htree node or an empty block
        }
        if ino != 0 && nl > 0 {
            named += 1;
        }
        p += rec;
    }
    p == bs && named > 0
}

/// `.` and `..` when the block starts with them: (the directory, its parent).
pub(super) fn dot_dot(b: &[u8]) -> Option<(u32, u32)> {
    if b.len() < 24 || le16(b, 4) != 12 || b[6] != 1 || b[8] != b'.' || b[20] != b'.' || b[21] != b'.' || b[18] != 2 {
        return None;
    }
    let (me, up) = (le32(b, 0), le32(b, 12));
    (me != 0 && up != 0).then_some((me, up))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(b: &mut [u8], at: usize, ino: u32, rec: u16, name: &[u8], ft: u8) {
        b[at..at + 4].copy_from_slice(&ino.to_le_bytes());
        b[at + 4..at + 6].copy_from_slice(&rec.to_le_bytes());
        b[at + 6] = name.len() as u8;
        b[at + 7] = ft;
        b[at + 8..at + 8 + name.len()].copy_from_slice(name);
    }

    fn rules() -> Rules {
        Rules {
            inodes_count: 1000,
            first_ino: 11,
            filetype: true,
            raw_names: false,
        }
    }

    /// A block as it looks after `rm` of a file in the middle: the entry
    /// before it grew over it, the bytes of the dead one stayed.
    fn block_with_dead(bs: usize) -> Vec<u8> {
        let mut b = vec![0u8; bs];
        put(&mut b, 0, 2, 12, b".", 2);
        put(&mut b, 12, 2, 12, b"..", 2);
        // "keep" (12 bytes used) swallowed "gone.txt" (16 bytes) and the rest
        put(&mut b, 24, 12, (bs - 24) as u16, b"keep", 1);
        put(&mut b, 36, 13, 16, b"gone.txt", 1);
        b
    }

    #[test]
    fn dead_entry_is_found_in_the_slack_of_the_previous_record() {
        let b = block_with_dead(1024);
        let mut out = Vec::new();
        scan_region(&b, 0, 1024, &rules(), &mut out);
        let dead: Vec<&DirRec> = out.iter().filter(|r| r.dead).collect();
        assert_eq!(dead.len(), 1);
        assert_eq!(dead[0].ino, 13);
        assert_eq!(dead[0].name, b"gone.txt");
        assert_eq!(dead[0].ftype, 1);
        assert!(out.iter().any(|r| !r.dead && r.name == b"keep"));
    }

    #[test]
    fn two_dead_entries_in_a_row_and_a_nested_one() {
        let mut b = vec![0u8; 1024];
        put(&mut b, 0, 2, 12, b".", 2);
        put(&mut b, 12, 2, 12, b"..", 2);
        put(&mut b, 24, 12, 1000, b"live", 1);
        // dead A (rec 28) holds dead C in its own slack; dead B follows
        put(&mut b, 36, 20, 28, b"aa", 1);
        put(&mut b, 48, 22, 16, b"cccccccc", 1);
        put(&mut b, 64, 21, 12, b"bb", 1);
        let mut out = Vec::new();
        scan_region(&b, 0, 1024, &rules(), &mut out);
        let mut names: Vec<Vec<u8>> = out.iter().filter(|r| r.dead).map(|r| r.name.clone()).collect();
        names.sort();
        assert_eq!(names, vec![b"aa".to_vec(), b"bb".to_vec(), b"cccccccc".to_vec()]);
    }

    #[test]
    fn first_entry_with_zeroed_inode_keeps_its_name() {
        let mut b = vec![0u8; 1024];
        put(&mut b, 0, 0, 20, b"first", 1);
        put(&mut b, 20, 14, 1004, b"next", 1);
        let mut out = Vec::new();
        scan_region(&b, 0, 1024, &rules(), &mut out);
        assert!(out.iter().any(|r| r.dead && r.ino == 0 && r.name == b"first"));
    }

    #[test]
    fn garbage_in_the_slack_is_not_an_entry() {
        let mut b = vec![0u8; 1024];
        put(&mut b, 0, 2, 12, b".", 2);
        put(&mut b, 12, 2, 12, b"..", 2);
        put(&mut b, 24, 12, 1000, b"live", 1);
        for (i, x) in b[36..200].iter_mut().enumerate() {
            *x = (i * 37 + 11) as u8;
        }
        let mut out = Vec::new();
        scan_region(&b, 0, 1024, &rules(), &mut out);
        assert!(out.iter().all(|r| !r.dead));
    }

    #[test]
    fn dir_block_detection() {
        let b = block_with_dead(1024);
        assert!(looks_like_dir_block(&b));
        assert_eq!(dot_dot(&b), Some((2, 2)));
        assert!(!looks_like_dir_block(&vec![0u8; 1024]));
        let mut node = vec![0u8; 1024];
        node[4..6].copy_from_slice(&1024u16.to_le_bytes());
        assert!(!looks_like_dir_block(&node));
    }
}
