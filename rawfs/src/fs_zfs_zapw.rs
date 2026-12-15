//! fs_zfs_zapw — serializes a whole ZAP object (micro or fat) from its
//! entries. The writer rebuilds a changed ZAP this way: the layout differs
//! from what OpenZFS would grow incrementally, but every invariant a reader
//! relies on holds (hash prefixes, pointer table, chains sorted by cd).

use super::dmu::{
    MZAP_ENT_LEN, MZAP_NAME_LEN, ZAP_FLAG_UINT64_KEY, ZAP_LEAF_MAGIC, ZAP_MAGIC, ZBT_HEADER,
    ZBT_LEAF, ZBT_MICRO, ZapEntry, ZapInfo, zap_hash,
};
use super::pool::{w16, w32, w64};

/// Largest microzap block.
pub const MZAP_MAX_BLKSZ: u64 = 128 << 10;
/// Block size of new fat ZAPs (fzap_default_block_shift).
pub const FZAP_BLOCK_SHIFT: u32 = 14;

/// Whether `entries` can be a microzap.
pub fn fits_micro(info: &ZapInfo, entries: &[ZapEntry]) -> bool {
    info.flags == 0
        && (entries.len() as u64 + 1) * MZAP_ENT_LEN as u64 <= MZAP_MAX_BLKSZ
        && entries.iter().all(|e| {
            e.name.len() < MZAP_NAME_LEN
                && !e.name.contains(&0)
                && e.int_len == 8
                && e.values.len() == 1
        })
}

/// Fills in the hash of every entry and gives new entries (cd ==
/// u32::MAX) the lowest collision differentiator free for their hash.
pub fn assign_hashes(info: &ZapInfo, entries: &mut [ZapEntry]) {
    for e in entries.iter_mut() {
        e.hash = zap_hash(info, &e.name);
    }
    for i in 0..entries.len() {
        if entries[i].cd != u32::MAX {
            continue;
        }
        let h = entries[i].hash;
        let mut cd = 0;
        while entries.iter().any(|x| x.hash == h && x.cd == cd) {
            cd += 1;
        }
        entries[i].cd = cd;
    }
}

/// A microzap block of `blksz` bytes.
pub fn build_micro(info: &ZapInfo, entries: &[ZapEntry], blksz: u64) -> Vec<u8> {
    let mut b = vec![0u8; blksz as usize];
    w64(&mut b, 0, ZBT_MICRO);
    w64(&mut b, 8, info.salt);
    w64(&mut b, 16, info.normflags);
    for (i, e) in entries.iter().enumerate() {
        let at = (i + 1) * MZAP_ENT_LEN;
        w64(&mut b, at, e.first());
        w32(&mut b, at + 8, e.cd);
        b[at + 14..at + 14 + e.name.len()].copy_from_slice(&e.name);
    }
    b
}

/// Smallest microzap block for `n` entries, never below `current`.
pub fn micro_blksz(n: usize, current: u64) -> u64 {
    let need = ((n as u64 + 1) * MZAP_ENT_LEN as u64)
        .next_power_of_two()
        .max(512);
    need.max(current).min(MZAP_MAX_BLKSZ)
}

fn name_bytes(info: &ZapInfo, e: &ZapEntry) -> Vec<u8> {
    if info.flags & ZAP_FLAG_UINT64_KEY != 0 {
        let mut v = e.name.clone();
        for w in v.chunks_exact_mut(8) {
            w.reverse();
        }
        v
    } else {
        let mut v = e.name.clone();
        v.push(0);
        v
    }
}

fn chunks_for(info: &ZapInfo, e: &ZapEntry) -> usize {
    let n = name_bytes(info, e).len();
    1 + n.div_ceil(21) + e.bytes.len().div_ceil(21).max(1)
}

const CHAIN_END: u16 = 0xffff;

fn leaf_capacity(bs: usize) -> usize {
    (bs - 2 * (bs / 32)) / 24 - 2
}

/// One fat ZAP leaf block holding `entries` (all with the given prefix).
fn build_leaf(info: &ZapInfo, bs: usize, prefix: u64, plen: u32, entries: &[&ZapEntry]) -> Vec<u8> {
    let mut b = vec![0u8; bs];
    let hash_shift = (bs / 32).trailing_zeros();
    let hashents = 1usize << hash_shift;
    let nchunks = leaf_capacity(bs);
    let chunks_at = 48 + 2 * hashents;
    w64(&mut b, 0, ZBT_LEAF);
    w64(&mut b, 16, prefix);
    w32(&mut b, 24, ZAP_LEAF_MAGIC);
    w16(&mut b, 30, entries.len() as u16);
    w16(&mut b, 32, plen as u16);
    b[36] = 1; // ZLF_ENTRIES_CDSORTED
    for i in 0..hashents {
        w16(&mut b, 48 + i * 2, CHAIN_END);
    }
    let mut next = 0usize;
    let put_array = |b: &mut Vec<u8>, data: &[u8], next: &mut usize| -> u16 {
        let first = *next;
        let pieces = data.len().div_ceil(21).max(1);
        for p in 0..pieces {
            let at = chunks_at + *next * 24;
            b[at] = 251;
            let s = p * 21;
            let e = (s + 21).min(data.len());
            if s < e {
                b[at + 1..at + 1 + (e - s)].copy_from_slice(&data[s..e]);
            }
            let link = if p + 1 == pieces {
                CHAIN_END
            } else {
                (*next + 1) as u16
            };
            w16(b, at + 22, link);
            *next += 1;
        }
        first as u16
    };
    // Entries sorted by (bucket, hash, cd) so chains are cd-sorted.
    let bucket = |h: u64| ((h >> (64 - hash_shift - plen)) as usize) & (hashents - 1);
    let mut order: Vec<&&ZapEntry> = entries.iter().collect();
    order.sort_by_key(|e| (bucket(e.hash), e.hash, e.cd));
    let mut last_in_bucket: Vec<Option<usize>> = vec![None; hashents];
    for e in order {
        let idx = next;
        next += 1;
        let name = name_bytes(info, e);
        let name_chunk = put_array(&mut b, &name, &mut next);
        let value_chunk = put_array(&mut b, &e.bytes, &mut next);
        let at = chunks_at + idx * 24;
        b[at] = 252;
        b[at + 1] = e.int_len;
        w16(&mut b, at + 2, CHAIN_END);
        w16(&mut b, at + 4, name_chunk);
        let name_numints = if info.flags & ZAP_FLAG_UINT64_KEY != 0 {
            name.len() / 8
        } else {
            name.len()
        };
        w16(&mut b, at + 6, name_numints as u16);
        w16(&mut b, at + 8, value_chunk);
        w16(&mut b, at + 10, (e.bytes.len() / e.int_len as usize) as u16);
        w32(&mut b, at + 12, e.cd);
        w64(&mut b, at + 16, e.hash);
        let bk = bucket(e.hash);
        match last_in_bucket[bk] {
            None => w16(&mut b, 48 + bk * 2, idx as u16),
            Some(prev) => w16(&mut b, chunks_at + prev * 24 + 2, idx as u16),
        }
        last_in_bucket[bk] = Some(idx);
    }
    // The rest is the free list.
    let nfree = nchunks - next;
    for i in next..nchunks {
        let at = chunks_at + i * 24;
        b[at] = 253;
        w16(
            &mut b,
            at + 22,
            if i + 1 == nchunks {
                CHAIN_END
            } else {
                (i + 1) as u16
            },
        );
    }
    w16(&mut b, 28, nfree as u16);
    w16(&mut b, 34, if nfree == 0 { CHAIN_END } else { next as u16 });
    b
}

/// Builds a fat ZAP: block 0 (header and maybe the embedded pointer
/// table), then the pointer table blocks if external, then the leaves.
/// Entries must have their hashes assigned.
pub fn build_fat(info: &ZapInfo, entries: &[ZapEntry], block_shift: u32) -> Option<Vec<Vec<u8>>> {
    let bs = 1usize << block_shift;
    let cap = leaf_capacity(bs);
    // Split hash space until every leaf fits.
    let mut leaves: Vec<(u64, u32, Vec<&ZapEntry>)> = Vec::new();
    let mut work: Vec<(u64, u32, Vec<&ZapEntry>)> = vec![(0, 0, entries.iter().collect())];
    while let Some((p, l, es)) = work.pop() {
        let need: usize = es.iter().map(|e| chunks_for(info, e)).sum();
        if need <= cap {
            leaves.push((p, l, es));
            continue;
        }
        if l >= 32 {
            return None;
        }
        let (mut a, mut b) = (Vec::new(), Vec::new());
        for e in es {
            if (e.hash >> (63 - l)) & 1 == 0 {
                a.push(e);
            } else {
                b.push(e);
            }
        }
        work.push((p << 1, l + 1, a));
        work.push((p << 1 | 1, l + 1, b));
    }
    leaves.sort_by_key(|(p, l, _)| (*p << (32 - *l), *l));
    let embedded_shift = block_shift - 4;
    let shift = leaves
        .iter()
        .map(|x| x.1)
        .max()
        .unwrap_or(0)
        .max(embedded_shift);
    let nptr = 1u64 << shift;
    let ptr_blocks = if shift == embedded_shift {
        0
    } else {
        (nptr * 8).div_ceil(bs as u64)
    };
    let first_leaf = 1 + ptr_blocks;
    let mut table = vec![0u64; nptr as usize];
    for (i, (p, l, _)) in leaves.iter().enumerate() {
        let lo = p << (shift - l);
        let n = 1u64 << (shift - l);
        for t in &mut table[lo as usize..(lo + n) as usize] {
            *t = first_leaf + i as u64;
        }
    }
    let mut blocks = Vec::new();
    let mut h = vec![0u8; bs];
    w64(&mut h, 0, ZBT_HEADER);
    w64(&mut h, 8, ZAP_MAGIC);
    w64(&mut h, 16, if ptr_blocks == 0 { 0 } else { 1 });
    w64(&mut h, 24, ptr_blocks);
    w64(&mut h, 32, shift as u64);
    w64(&mut h, 56, first_leaf + leaves.len() as u64);
    w64(&mut h, 64, leaves.len() as u64);
    w64(&mut h, 72, entries.len() as u64);
    w64(&mut h, 80, info.salt);
    w64(&mut h, 88, info.normflags);
    w64(&mut h, 96, info.flags);
    if ptr_blocks == 0 {
        for (i, t) in table.iter().enumerate() {
            w64(&mut h, bs / 2 + i * 8, *t);
        }
    }
    blocks.push(h);
    for pb in 0..ptr_blocks as usize {
        let mut b = vec![0u8; bs];
        for i in 0..bs / 8 {
            if let Some(t) = table.get(pb * bs / 8 + i) {
                w64(&mut b, i * 8, *t);
            }
        }
        blocks.push(b);
    }
    for (p, l, es) in &leaves {
        blocks.push(build_leaf(info, bs, *p, *l, es));
    }
    Some(blocks)
}

/// A new entry with a u64 value (cd to be assigned).
pub fn entry_u64(name: &[u8], v: u64) -> ZapEntry {
    ZapEntry {
        name: name.to_vec(),
        int_len: 8,
        values: vec![v],
        bytes: v.to_be_bytes().to_vec(),
        cd: u32::MAX,
        hash: 0,
    }
}

/// A new entry with an array of integers of `int_len` bytes.
pub fn entry_ints(name: &[u8], int_len: u8, values: &[u64]) -> ZapEntry {
    let mut bytes = Vec::new();
    for v in values {
        bytes.extend_from_slice(&v.to_be_bytes()[8 - int_len as usize..]);
    }
    ZapEntry {
        name: name.to_vec(),
        int_len,
        values: values.to_vec(),
        bytes,
        cd: u32::MAX,
        hash: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(n: usize, name_len: usize) {
        let info = ZapInfo {
            micro: false,
            salt: 0x1234_5678_9abc_def1,
            block_shift: FZAP_BLOCK_SHIFT,
            ..ZapInfo::default()
        };
        let mut entries: Vec<ZapEntry> = (0..n)
            .map(|i| {
                entry_u64(
                    format!("{i:0width$}", width = name_len).as_bytes(),
                    i as u64 * 7,
                )
            })
            .collect();
        entries.push(entry_ints(b"layout", 2, &[5, 6, 4, 12, 13]));
        assign_hashes(&info, &mut entries);
        let blocks = build_fat(&info, &entries, FZAP_BLOCK_SHIFT).unwrap();
        let data: Vec<u8> = blocks.concat();
        let (got_info, mut got) =
            crate::fs_zfs::dmu::parse_zap_blocks(&data, 1 << FZAP_BLOCK_SHIFT).unwrap();
        assert!(!got_info.micro);
        assert_eq!(got_info.num_entries as usize, entries.len());
        got.sort_by(|a, b| a.name.cmp(&b.name));
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(got.len(), entries.len());
        for (a, b) in got.iter().zip(&entries) {
            assert_eq!(a.name, b.name);
            assert_eq!(a.values, b.values);
            assert_eq!(a.cd, b.cd);
            assert_eq!(a.hash, b.hash);
        }
        // Lookups through the pointer table find every entry.
        let z = crate::fs_zfs::dmu::Zap::from_bytes(data, 1 << FZAP_BLOCK_SHIFT).unwrap();
        for e in &entries {
            assert_eq!(
                z.lookup(&e.name).unwrap().map(|x| x.values),
                Some(e.values.clone())
            );
        }
    }

    #[test]
    fn zfs_fat_zap_round_trip() {
        roundtrip(1, 3);
        roundtrip(300, 8);
        roundtrip(5000, 60);
        roundtrip(40_000, 12);
    }

    #[test]
    fn zfs_micro_zap_round_trip() {
        let info = ZapInfo {
            micro: true,
            salt: 77,
            ..ZapInfo::default()
        };
        let mut entries: Vec<ZapEntry> = (0..100)
            .map(|i| entry_u64(format!("n{i}").as_bytes(), i))
            .collect();
        assign_hashes(&info, &mut entries);
        assert!(fits_micro(&info, &entries));
        let bs = micro_blksz(entries.len(), 512);
        let b = build_micro(&info, &entries, bs);
        let (gi, got) = crate::fs_zfs::dmu::parse_zap_blocks(&b, bs as usize).unwrap();
        assert!(gi.micro);
        assert_eq!(got.len(), 100);
    }

    /// A normalized (case-folding) ZAP, as the snapshot name map is: the
    /// hash is taken over the upper-cased name, whatever its length.
    #[test]
    fn zfs_normalized_zap_hashes_upper_case() {
        let info = ZapInfo {
            micro: false,
            salt: 0x0123_4567_89ab_cdef,
            normflags: crate::fs_zfs::dmu::U8_TOUPPER,
            block_shift: FZAP_BLOCK_SHIFT,
            ..ZapInfo::default()
        };
        assert_eq!(zap_hash(&info, b"Snap-1"), zap_hash(&info, b"SNAP-1"));
        assert_ne!(
            zap_hash(&info, b"Snap-1"),
            zap_hash(&ZapInfo { normflags: 0, ..info.clone() }, b"Snap-1")
        );
        let long = "a-snapshot-name-of-more-than-fifty-characters-in-all-ok";
        assert!(long.len() >= MZAP_NAME_LEN);
        let mut entries = vec![
            entry_u64(long.as_bytes(), 11),
            entry_u64(b"short", 12),
        ];
        assign_hashes(&info, &mut entries);
        assert!(!fits_micro(&info, &entries) || entries.iter().all(|e| e.name.len() < MZAP_NAME_LEN));
        let blocks = build_fat(&info, &entries, FZAP_BLOCK_SHIFT).unwrap();
        let data: Vec<u8> = blocks.concat();
        let z = crate::fs_zfs::dmu::Zap::from_bytes(data, 1 << FZAP_BLOCK_SHIFT).unwrap();
        assert_eq!(z.info.normflags, crate::fs_zfs::dmu::U8_TOUPPER);
        // Found under any case of the name.
        assert_eq!(z.lookup(long.to_uppercase().as_bytes()).unwrap().map(|e| e.first()), Some(11));
        assert_eq!(z.lookup(b"SHORT").unwrap().map(|e| e.first()), Some(12));
        assert!(z.lookup(b"other").unwrap().is_none());
    }

    #[test]
    fn zfs_norm_key_only_for_ascii() {
        use crate::fs_zfs::dmu::{U8_TOUPPER, norm_key};
        assert_eq!(norm_key(0, "caf\u{e9}".as_bytes()).as_deref(), Some("caf\u{e9}".as_bytes()));
        assert_eq!(norm_key(U8_TOUPPER, b"abC").as_deref(), Some(&b"ABC"[..]));
        // formC alone (0x50) leaves ASCII as it is.
        assert_eq!(norm_key(0x50, b"abC").as_deref(), Some(&b"abC"[..]));
        // Anything else needs the Unicode tables.
        assert!(norm_key(U8_TOUPPER, "caf\u{e9}".as_bytes()).is_none());
        assert!(norm_key(0x10, "caf\u{e9}".as_bytes()).is_none());
    }
}
