//! The ReiserFS 3 journal, read the way the kernel's `journal_read` replays it
//! at mount, but in memory: the committed transactions that were not yet
//! written to their places become an overlay (real block -> block of the
//! journal that holds its newest content), and the reader looks every block
//! up there first. The volume itself is never touched.
//!
//! Layout (`reiserfs.h`): the journal is `jp_journal_size` blocks from
//! `jp_journal_1st_block`, a ring, followed by the journal header block
//! (`j_last_flush_trans_id`, `j_first_unflushed_offset`, `j_mount_id`). A
//! transaction is a description block (`j_trans_id`, `j_len`, `j_mount_id`,
//! then the real block numbers, and `ReIsErLB` in the last 12 bytes), the
//! `j_len` logged blocks, and a commit block (`j_trans_id`, `j_len`, then the
//! real block numbers that did not fit in the description block).

use std::collections::HashMap;

use crate::fs_core::{FsError, Result};

/// The magic at `block_size - 12` of a description block.
const DESC_MAGIC: &[u8; 8] = b"ReIsErLB";
/// `JOURNAL_TRANS_MAX_DEFAULT`.
const TRANS_MAX_DEFAULT: u32 = 1024;

/// The journal parameters of the super block (`struct journal_params`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Params {
    pub first: u32,
    pub dev: u32,
    pub size: u32,
    pub trans_max: u32,
}

/// Reads whole blocks of the volume, without any overlay.
pub(crate) trait RawBlocks {
    fn raw(&self, n: u64) -> Result<Vec<u8>>;
}

/// What the replay found.
#[derive(Debug, Default)]
pub(crate) struct Replay {
    /// Real block -> the journal block that holds what it should contain.
    pub overlay: HashMap<u64, u64>,
    /// Transactions that were replayed.
    pub transactions: usize,
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

#[derive(Clone, Copy)]
struct Desc {
    id: u32,
    len: u32,
    mount: u32,
}

fn desc_of(b: &[u8]) -> Desc {
    Desc { id: le32(b, 0), len: le32(b, 4), mount: le32(b, 8) }
}

struct Ctx<'a> {
    rd: &'a dyn RawBlocks,
    jp: Params,
    trans_max: u32,
    bs: usize,
    block_count: u64,
}

impl Ctx<'_> {
    /// Journal block at ring offset `off` (taken modulo the journal size).
    fn jblock(&self, off: u64) -> Result<Vec<u8>> {
        self.rd.raw(u64::from(self.jp.first) + off % u64::from(self.jp.size))
    }

    /// `journal_compare_desc_commit`: true when the commit block does not match.
    fn commit_mismatch(&self, d: Desc, c: &[u8]) -> bool {
        let (cid, clen) = (le32(c, 0), le32(c, 4));
        cid != d.id || clen != d.len || clen > self.trans_max || clen == 0
    }

    /// `journal_transaction_is_valid`: 1 valid, 0 not a description block,
    /// -1 invalid (a bad commit, a bad length or an old mount).
    fn is_valid(
        &self,
        off: u64,
        d: &[u8],
        oldest_invalid: Option<&mut u32>,
        newest_mount: Option<u32>,
    ) -> Result<i8> {
        let desc = desc_of(d);
        if desc.len == 0 || &d[self.bs - 12..self.bs - 4] != DESC_MAGIC {
            return Ok(0);
        }
        if let Some(oi) = oldest_invalid.as_deref() {
            if *oi != 0 && desc.id > *oi {
                return Ok(0);
            }
        }
        if newest_mount.is_some_and(|m| m > desc.mount) {
            return Ok(-1);
        }
        if desc.len > self.trans_max {
            return Ok(-1);
        }
        let c = self.jblock(off + u64::from(desc.len) + 1)?;
        if self.commit_mismatch(desc, &c) {
            if let Some(oi) = oldest_invalid {
                *oi = desc.id;
            }
            return Ok(-1);
        }
        Ok(1)
    }

    /// `journal_read_transaction`: records the blocks of the transaction at
    /// ring offset `off`. `Ok(Some(next))` is the offset after it, `Ok(None)`
    /// means "not a transaction to replay" (the replay ends).
    fn read_transaction(
        &self,
        off: u64,
        oldest_trans: u32,
        newest_mount: u32,
        out: &mut HashMap<u64, u64>,
    ) -> Result<Option<u64>> {
        let d = self.jblock(off)?;
        let desc = desc_of(&d);
        if desc.id < oldest_trans || desc.mount != newest_mount {
            return Ok(None);
        }
        // A garbage length must not make a huge read: the commit block has to
        // agree and the length is bounded by the transaction maximum.
        if desc.len > self.trans_max {
            return Ok(None);
        }
        let c = self.jblock(off + u64::from(desc.len) + 1)?;
        if self.commit_mismatch(desc, &c) {
            return Ok(None);
        }
        let half = (self.bs - 24) / 4;
        let (first, size) = (u64::from(self.jp.first), u64::from(self.jp.size));
        for i in 0..desc.len as usize {
            let real = if i < half {
                u64::from(le32(&d, 12 + 4 * i))
            } else {
                let at = 8 + 4 * (i - half);
                if at + 4 > self.bs {
                    return Err(replay_failed("a commit block lists too many blocks"));
                }
                u64::from(le32(&c, at))
            };
            if real >= self.block_count {
                return Err(replay_failed("a block to replay is outside the file system"));
            }
            if real >= first && real < first + size + 1 {
                return Err(replay_failed("a block to replay is inside the journal"));
            }
            out.insert(real, first + (off + 1 + i as u64) % size);
        }
        Ok(Some((off + u64::from(desc.len) + 2) % size))
    }
}

fn replay_failed(why: &str) -> FsError {
    FsError::Corrupt(format!("reiserfs: the journal cannot be replayed ({why})"))
}

/// Finds the committed transactions that were not flushed and returns the
/// overlay that applies them. `bs` is the block size and `block_count` the
/// size of the file system in blocks.
pub(crate) fn replay(rd: &dyn RawBlocks, jp: Params, bs: usize, block_count: u64) -> Result<Replay> {
    let size = u64::from(jp.size);
    let first = u64::from(jp.first);
    if size == 0 || first.saturating_add(size) >= block_count || bs < 512 {
        return Ok(Replay::default());
    }
    let trans_max = if jp.trans_max == 0 { TRANS_MAX_DEFAULT } else { jp.trans_max };
    let cx = Ctx { rd, jp, trans_max, bs, block_count };
    let hdr = rd.raw(first + size)?;
    let last_flush = le32(&hdr, 0);
    let first_unflushed = u64::from(le32(&hdr, 4));
    let hdr_mount = le32(&hdr, 8);

    let mut oldest_start: Option<u64> = None;
    let mut oldest_trans = 0u32;
    let mut newest_mount = 9u32;
    let mut go = true;
    if first_unflushed < size && last_flush > 0 {
        // The header names the first transaction that was not flushed; when
        // that block is not a valid transaction there is nothing to replay.
        oldest_start = Some(first_unflushed);
        oldest_trans = last_flush.wrapping_add(1);
        newest_mount = hdr_mount;
        let d = cx.jblock(first_unflushed)?;
        if cx.is_valid(first_unflushed, &d, None, None)? == 0 {
            go = false;
        }
    } else {
        // No usable header: look at the whole ring for transactions and take
        // the oldest.
        let mut oldest_invalid = 0u32;
        let mut cur = 0u64;
        while cur < size {
            let d = cx.jblock(cur)?;
            if cx.is_valid(cur, &d, Some(&mut oldest_invalid), Some(newest_mount))? == 1 {
                let desc = desc_of(&d);
                match oldest_start {
                    None => {
                        oldest_trans = desc.id;
                        oldest_start = Some(cur);
                        newest_mount = desc.mount;
                    }
                    Some(_) if oldest_trans > desc.id => {
                        oldest_trans = desc.id;
                        oldest_start = Some(cur);
                    }
                    Some(_) => {}
                }
                if newest_mount < desc.mount {
                    newest_mount = desc.mount;
                }
                cur += u64::from(desc.len) + 2;
            } else {
                cur += 1;
            }
        }
    }

    let mut out = Replay::default();
    if let Some(start) = oldest_start.filter(|_| go && oldest_trans > 0) {
        let mut cur = start;
        // The ring cannot hold more transactions than blocks.
        for _ in 0..size {
            match cx.read_transaction(cur, oldest_trans, newest_mount, &mut out.overlay)? {
                Some(next) => {
                    out.transactions += 1;
                    cur = next;
                    if cur == start {
                        break;
                    }
                }
                None => break,
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem(Vec<Vec<u8>>);

    impl RawBlocks for Mem {
        fn raw(&self, n: u64) -> Result<Vec<u8>> {
            self.0.get(n as usize).cloned().ok_or_else(|| FsError::BadImage("past the end".into()))
        }
    }

    const BS: usize = 512;

    fn put(m: &mut [Vec<u8>], at: usize, vals: &[u32]) {
        for (i, v) in vals.iter().enumerate() {
            m[at][4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
        }
    }

    /// A 16-block volume, journal of 8 blocks at block 4 (header at 12), one
    /// transaction of two blocks at ring offset 2 logging blocks 3 and 14.
    fn volume(last_flush: u32, first_unflushed: u32) -> Mem {
        let mut m = vec![vec![0u8; BS]; 16];
        let jp_first = 4usize;
        put(&mut m, jp_first + 8, &[last_flush, first_unflushed, 12]);
        // description at ring offset 2
        let d = jp_first + 2;
        put(&mut m, d, &[last_flush + 1, 2, 12, 3, 14]);
        m[d][BS - 12..BS - 4].copy_from_slice(DESC_MAGIC);
        // logged blocks at ring offsets 3 and 4
        m[jp_first + 3][0] = 0xaa;
        m[jp_first + 4][0] = 0xbb;
        // commit at ring offset 5
        put(&mut m, jp_first + 5, &[last_flush + 1, 2]);
        Mem(m)
    }

    fn jp() -> Params {
        Params { first: 4, dev: 0, size: 8, trans_max: 1024 }
    }

    #[test]
    fn a_pending_transaction_becomes_an_overlay() {
        let m = volume(10, 2);
        let r = replay(&m, jp(), BS, 16).unwrap();
        assert_eq!(r.transactions, 1);
        assert_eq!(r.overlay.get(&3), Some(&7));
        assert_eq!(r.overlay.get(&14), Some(&8));
    }

    #[test]
    fn a_flushed_journal_replays_nothing() {
        // the header points past the transaction
        let m = volume(10, 6);
        assert_eq!(replay(&m, jp(), BS, 16).unwrap().transactions, 0);
    }

    #[test]
    fn a_header_without_state_scans_the_ring() {
        let m = volume(0, 0);
        let r = replay(&m, jp(), BS, 16).unwrap();
        assert_eq!(r.transactions, 1);
        assert_eq!(r.overlay.len(), 2);
    }

    #[test]
    fn a_torn_commit_is_not_replayed() {
        let mut m = volume(10, 2);
        m.0[4 + 5][0] ^= 0xff;
        assert_eq!(replay(&m, jp(), BS, 16).unwrap().transactions, 0);
    }

    #[test]
    fn a_target_inside_the_journal_is_an_error() {
        let mut m = volume(10, 2);
        put(&mut m.0, 4 + 2, &[11, 2, 12, 6, 14]);
        assert!(replay(&m, jp(), BS, 16).is_err());
    }
}
