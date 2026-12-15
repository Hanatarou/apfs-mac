//! dm-vdo volumes of LVM2 (`vdo` and `vdo-pool` segments): LZ4, the
//! geometry and super block, the block map walk (zero, uncompressed and
//! compressed mappings), the recovery journal replayed over a dirty volume,
//! the write path (judged by an audit written here from the format, which
//! walks the block map and checks every reference count, the slab summary,
//! the journals and the usage counters), power cuts at every write of a
//! transaction, and a logical volume of a VDO pool through the volume group.
//!
//! Every volume is built here, in Rust, from the format; images made by the
//! kernel (`fixtures/vdo`) are the judge when present.

use rawfscore::disk::{DiskSource, read_exact_at};
use rawfscore::fs_core::FsError;
use rawfscore::vdev_lvm::vdo::fmt as f;
use rawfscore::vdev_lvm::vdo::{Location, VdoVolume, lz4};
use rawfscore::vdev_lvm::{assemble, pvs_on, share};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// An in-memory device that can lose power

#[derive(Clone)]
struct Mem {
    data: Arc<Mutex<Vec<u8>>>,
    /// Writes still allowed before the power goes.
    budget: Arc<AtomicI64>,
    writes: Arc<AtomicU64>,
}

impl Mem {
    fn new(size: usize) -> Mem {
        Mem::from_bytes(vec![0; size])
    }
    fn from_bytes(v: Vec<u8>) -> Mem {
        Mem { data: Arc::new(Mutex::new(v)), budget: Arc::new(AtomicI64::new(i64::MAX)), writes: Arc::new(AtomicU64::new(0)) }
    }
    /// A deep copy with its own counters.
    fn fork(&self) -> Mem {
        Mem::from_bytes(self.bytes())
    }
    fn bytes(&self) -> Vec<u8> {
        self.data.lock().unwrap().clone()
    }
    fn put(&self, at: u64, d: &[u8]) {
        self.data.lock().unwrap()[at as usize..at as usize + d.len()].copy_from_slice(d);
    }
    fn get(&self, at: u64, len: usize) -> Vec<u8> {
        self.data.lock().unwrap()[at as usize..at as usize + len].to_vec()
    }
    fn block(&self, pbn: u64) -> Vec<u8> {
        self.get(pbn * 4096, 4096)
    }
    fn power_after(&self, writes: i64) {
        self.budget.store(writes, Ordering::SeqCst);
    }
    fn writes(&self) -> u64 {
        self.writes.load(Ordering::SeqCst)
    }
}

impl DiskSource for Mem {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let g = self.data.lock().unwrap();
        if offset as usize >= g.len() {
            return Ok(0);
        }
        let n = buf.len().min(g.len() - offset as usize);
        buf[..n].copy_from_slice(&g[offset as usize..offset as usize + n]);
        Ok(n)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<usize> {
        if self.budget.fetch_sub(1, Ordering::SeqCst) <= 0 {
            self.budget.store(0, Ordering::SeqCst);
            return Err(io::Error::other("power cut"));
        }
        let mut g = self.data.lock().unwrap();
        if offset as usize + buf.len() > g.len() {
            return Err(io::Error::other("past the end"));
        }
        g[offset as usize..offset as usize + buf.len()].copy_from_slice(buf);
        self.writes.fetch_add(1, Ordering::SeqCst);
        Ok(buf.len())
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.data.lock().unwrap().len() as u64)
    }
}

fn pattern(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(12345);
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        })
        .collect()
}

/// A block that compresses very well.
fn squashy(seed: u8) -> Vec<u8> {
    let mut v = vec![b'a' + seed % 26; 4096];
    v[..8].copy_from_slice(&[seed, 1, 2, 3, 4, 5, 6, 7]);
    v
}

fn open(mem: &Mem, writable: bool) -> Result<VdoVolume, FsError> {
    VdoVolume::open(share(Box::new(mem.clone())), writable)
}

// ---------------------------------------------------------------------------
// LZ4

#[test]
fn lz4_blocks_decode_and_round_trip() {
    // 4 literals, a match of 8 bytes at distance 4, 5 final literals.
    let block = [0x44, b'a', b'b', b'c', b'd', 0x04, 0x00, 0x50, b'x', b'y', b'z', b'!', b'?'];
    assert_eq!(lz4::decompress(&block, 17).unwrap(), b"abcdabcdabcdxyz!?");
    assert!(lz4::decompress(&block, 16).is_none(), "wrong output size");
    assert!(lz4::decompress(&block[..block.len() - 1], 17).is_none(), "truncated");
    let mut inputs: Vec<Vec<u8>> = vec![vec![0; 4096], vec![7; 4095], pattern(4096, 1), squashy(3), b"abcabcabcabcabcabcabcabcabcabcabc".to_vec()];
    let mut mixed = pattern(1000, 9);
    mixed.extend(vec![0xAB; 2000]);
    mixed.extend(pattern(1096, 10));
    inputs.push(mixed);
    for (i, d) in inputs.iter().enumerate() {
        let c = lz4::compress(d);
        assert_eq!(lz4::decompress(&c, d.len()).as_deref(), Some(&d[..]), "input {i}");
    }
    assert!(lz4::compress(&vec![0; 4096]).len() < 64);
}

#[test]
fn lz4_never_panics_or_overruns_on_garbage() {
    for seed in 0..2000u32 {
        let n = 1 + (seed as usize * 7) % 200;
        let g = pattern(n, seed);
        let _ = lz4::decompress(&g, 4096);
        let _ = lz4::decompress(&g, n);
        let _ = lz4::decompress(&g, 0);
    }
    // A match that reaches before the start of the output.
    assert!(lz4::decompress(&[0x14, b'a', 0x09, 0x00, 0x50, 1, 2, 3, 4, 5], 12).is_none());
    // A length that never ends.
    assert!(lz4::decompress(&[0xF0, 0xFF, 0xFF, 0xFF], 4096).is_none());
}

// ---------------------------------------------------------------------------
// A VDO volume built from the format

const SLAB: u64 = 512;
const JN: u64 = 8;
const RJ: u64 = 64;
const SLABS: u64 = 6;
const ROOTS: u64 = 4;
const LOGICAL: u64 = 20_000;
const SUPER_AT: u64 = 9;
const BM_AT: u64 = 10;
const DEPOT_AT: u64 = 14;
const RJ_AT: u64 = DEPOT_AT + SLAB * SLABS;
const SUM_AT: u64 = RJ_AT + RJ;
const TOTAL: u64 = SUM_AT + 64;
const DATA_BLOCKS: u64 = SLAB - JN - 1;
const NONCE: u64 = 0x5eed_1234_abcd_0001;

fn geometry() -> f::Geometry {
    f::Geometry { version: 5, unused: 0, nonce: NONCE, uuid: [9; 16], bio_offset: 0, regions: [(0, 1), (1, SUPER_AT)], index_mem: 0, sparse: false }
}

fn superblock(state: u32, lbu: u64, bmdb: u64, start: u64) -> f::SuperBlock {
    let sc = f::SlabConfig {
        slab_blocks: SLAB,
        data_blocks: DATA_BLOCKS,
        reference_count_blocks: 1,
        slab_journal_blocks: JN,
        flushing_threshold: 6,
        blocking_threshold: 7,
        scrubbing_threshold: 7,
    };
    f::SuperBlock {
        unused: 0,
        volume_version: f::Version { major: 67, minor: 0 },
        component_version: f::Version { major: 41, minor: 0 },
        state,
        complete_recoveries: 0,
        read_only_recoveries: 0,
        config: f::VdoConfig { logical_blocks: LOGICAL, physical_blocks: TOTAL, slab_size: SLAB, recovery_journal_size: RJ, slab_journal_blocks: JN },
        nonce: NONCE,
        first_free: 0,
        last_free: 0,
        partitions: vec![
            f::Partition { id: f::PART_SLAB_DEPOT, offset: DEPOT_AT, base: 0, count: SLAB * SLABS },
            f::Partition { id: f::PART_RECOVERY_JOURNAL, offset: RJ_AT, base: 0, count: RJ },
            f::Partition { id: f::PART_SLAB_SUMMARY, offset: SUM_AT, base: 0, count: 64 },
            f::Partition { id: f::PART_BLOCK_MAP, offset: BM_AT, base: 0, count: ROOTS },
        ],
        journal: f::JournalState { journal_start: start, logical_blocks_used: lbu, block_map_data_blocks: bmdb },
        depot: f::DepotState { slab_config: sc, first_block: DEPOT_AT, last_block: DEPOT_AT + SLAB * SLABS, zone_count: 0 },
        block_map: f::BlockMapState { flat_page_origin: 1, flat_page_count: 0, root_origin: BM_AT, root_count: ROOTS },
    }
}

/// (root, [leaf slot, h1, h2, h3, h4 slots]) of a logical block.
fn slots_of(lbn: u64) -> (u64, [usize; 5]) {
    let page = lbn / 812;
    let mut idx = page / ROOTS;
    let mut s = [(lbn % 812) as usize, 0, 0, 0, 0];
    for x in s.iter_mut().skip(1) {
        *x = (idx % 812) as usize;
        idx /= 812;
    }
    (page % ROOTS, s)
}

/// Builds a volume that is in use: data, compressed blocks and the tree
/// pages in the first slab.
struct Builder {
    mem: Mem,
    next: u64,
    counts: BTreeMap<u64, u8>,
    pages: BTreeMap<u64, Vec<u8>>,
    mapped: u64,
    tree: u64,
}

impl Builder {
    fn new() -> Builder {
        let mem = Mem::new((TOTAL * 4096) as usize);
        mem.put(0, &geometry().encode());
        Builder { mem, next: DEPOT_AT, counts: BTreeMap::new(), pages: BTreeMap::new(), mapped: 0, tree: 0 }
    }

    fn alloc(&mut self) -> u64 {
        let p = self.next;
        self.next += 1;
        assert!(p < DEPOT_AT + DATA_BLOCKS);
        p
    }

    fn set_map(&mut self, lbn: u64, m: f::Mapping) {
        let (root, s) = slots_of(lbn);
        let mut parent = BM_AT + root;
        for level in (1..=4).rev() {
            let page = self.pages.entry(parent).or_insert_with(|| f::format_page(NONCE, parent, true));
            let e = f::page_entry(page, s[level]);
            let child = if e.is_mapped() {
                e.pbn
            } else {
                let c = self.alloc();
                self.counts.insert(c, 254);
                self.tree += 1;
                let page = self.pages.get_mut(&parent).unwrap();
                f::set_page_entry(page, s[level], f::Mapping { pbn: c, state: 1 });
                c
            };
            parent = child;
        }
        let page = self.pages.entry(parent).or_insert_with(|| f::format_page(NONCE, parent, true));
        f::set_page_entry(page, s[0], m);
    }

    fn data(&mut self, lbn: u64, bytes: &[u8]) -> u64 {
        let pbn = self.alloc();
        self.mem.put(pbn * 4096, bytes);
        self.counts.insert(pbn, 1);
        self.set_map(lbn, f::Mapping { pbn, state: 1 });
        self.mapped += 1;
        pbn
    }

    fn zero(&mut self, lbn: u64) {
        self.set_map(lbn, f::Mapping::ZERO);
        self.mapped += 1;
    }

    /// Blocks `items` share one compressed block (one slot each).
    fn compressed(&mut self, items: &[(u64, Vec<u8>)]) -> u64 {
        let frags: Vec<Vec<u8>> = items.iter().map(|(_, d)| lz4::compress(d)).collect();
        let refs: Vec<&[u8]> = frags.iter().map(|v| &v[..]).collect();
        let blk = f::pack_compressed_block(&refs).unwrap();
        let pbn = self.alloc();
        self.mem.put(pbn * 4096, &blk);
        self.counts.insert(pbn, items.len() as u8);
        for (i, (lbn, _)) in items.iter().enumerate() {
            self.set_map(*lbn, f::Mapping { pbn, state: 2 + i as u8 });
            self.mapped += 1;
        }
        pbn
    }

    fn finish(self, state: u32) -> Mem {
        let b = self;
        for (pbn, page) in &b.pages {
            let mut p = page.clone();
            p[32] = 1;
            b.mem.put(pbn * 4096, &p);
        }
        let mut counts = vec![0u8; DATA_BLOCKS as usize];
        for (pbn, c) in &b.counts {
            counts[(pbn - DEPOT_AT) as usize] = *c;
        }
        b.mem.put((DEPOT_AT + DATA_BLOCKS) * 4096, &f::pack_ref_block(&counts, (0, 0)));
        let free = counts.iter().filter(|&&c| c == 0).count() as u64;
        b.mem.put(SUM_AT * 4096, &[0, f::fullness_hint(free, 3) | 0x40]);
        b.mem.put(SUPER_AT * 4096, &superblock(state, b.mapped, b.tree, 1).encode());
        b.mem
    }
}

/// The standard volume of the tests.
fn sample_volume() -> Mem {
    let mut b = Builder::new();
    b.data(1, &pattern(4096, 1));
    b.data(2, &pattern(4096, 2));
    b.data(3, &pattern(4096, 3));
    b.compressed(&[(10, squashy(1)), (11, squashy(2)), (12, squashy(3))]);
    b.zero(20);
    b.data(900, &pattern(4096, 900));
    b.data(3300, &pattern(4096, 3300));
    b.finish(f::STATE_CLEAN)
}

// ---------------------------------------------------------------------------
// The audit: everything the format says must hold, judged from the bytes

fn u32at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

struct Audit {
    state: u32,
    /// lbn -> (pbn, state)
    map: BTreeMap<u64, (u64, u8)>,
}

fn raw_entry(page: &[u8], slot: usize) -> (u64, u8) {
    let at = 36 + slot * 5;
    ((((page[at] >> 4) as u64) << 32) | u32at(page, at + 1) as u64, page[at] & 15)
}

fn walk(mem: &Mem, pbn: u64, level: u32, prefix: u64, root: u64, out: &mut Audit, tree: &mut BTreeSet<u64>) {
    let page = mem.block(pbn);
    if page.iter().all(|&b| b == 0) && level == 4 {
        return;
    }
    assert_eq!(u32at(&page, 0), 4, "page {pbn} major");
    assert_eq!(u32at(&page, 4), 1, "page {pbn} minor");
    assert_eq!(u64at(&page, 8), NONCE, "page {pbn} nonce");
    assert_eq!(u64at(&page, 16), pbn, "page {pbn} own pbn");
    assert_eq!(page[32], 1, "page {pbn} initialized");
    for slot in 0..812usize {
        let (p, st) = raw_entry(&page, slot);
        if level == 0 {
            if st != 0 {
                let lbn = (root + ROOTS * prefix) * 812 + slot as u64;
                assert!(out.map.insert(lbn, (p, st)).is_none());
            }
        } else if st != 0 {
            assert_eq!(st, 1, "tree entry of page {pbn} compressed");
            assert!(p >= DEPOT_AT && p < DEPOT_AT + SLAB * SLABS, "tree entry outside slabs");
            assert!(tree.insert(p), "tree page {p} referenced twice");
            let next = match level {
                4 => slot as u64,
                _ => prefix * 812 + slot as u64,
            };
            walk(mem, p, level - 1, next, root, out, tree);
        }
    }
}

/// Checks a volume that is not being written; returns what it maps.
fn audit(mem: &Mem) -> Audit {
    let sb = mem.block(SUPER_AT);
    let sbk = f::parse_super_block(&sb, &geometry()).expect("super block");
    let mut out = Audit { state: sbk.state, map: BTreeMap::new() };
    let mut tree = BTreeSet::new();
    for r in 0..ROOTS {
        walk(mem, BM_AT + r, 4, 0, r, &mut out, &mut tree);
    }
    // Expected reference counts.
    let mut want: HashMap<u64, u32> = HashMap::new();
    for p in &tree {
        want.insert(*p, 254);
    }
    for (p, st) in out.map.values() {
        if *p != 0 {
            assert_ne!(*st, 0);
            *want.entry(*p).or_default() += 1;
        }
    }
    assert_eq!(sbk.journal.logical_blocks_used, out.map.len() as u64, "logical blocks used");
    assert_eq!(sbk.journal.block_map_data_blocks, tree.len() as u64, "block map data blocks");
    // Slabs: summary, counts, journal tail.
    for slab in 0..SLABS {
        let sum = mem.get(SUM_AT * 4096 + slab * 2, 2);
        let (tail, load, dirty) = (sum[0] as u64, sum[1] & 0x40 != 0, sum[1] & 0x80 != 0);
        assert!(!dirty, "slab {slab} left dirty");
        let origin = DEPOT_AT + slab * SLAB;
        let mut free = 0u64;
        for i in 0..DATA_BLOCKS {
            let pbn = origin + i;
            let expect = want.get(&pbn).copied().unwrap_or(0);
            if expect == 0 {
                free += 1;
            }
            if load {
                let blk = mem.block(origin + DATA_BLOCKS);
                let got = blk[(i as usize / 504) * 512 + 8 + i as usize % 504] as u32;
                assert_eq!(got, expect, "slab {slab} block {i} (pbn {pbn}) reference count");
            } else {
                assert_eq!(expect, 0, "slab {slab} is blank but block {i} is in use");
            }
        }
        let hint = if free == 0 { 0 } else { ((free >> 3).max(1)).min(63) as u8 };
        if load {
            assert_eq!(sum[1] & 0x3F, hint, "slab {slab} fullness hint");
        }
        if tail != 0 {
            let jb = mem.block(origin + DATA_BLOCKS + 1 + (tail + JN - 1) % JN);
            assert_eq!(u32at(&jb, 32) & 0xFF, 2, "slab {slab} journal block type");
            assert_eq!(u64at(&jb, 24), NONCE);
            assert_eq!((u64at(&jb, 8) + 1) % JN, tail, "slab {slab} tail");
        }
    }
    out
}

/// What logical block `lbn` holds, read through the engine.
fn read_lbn(v: &VdoVolume, lbn: u64) -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    assert_eq!(v.read(lbn * 4096, &mut b).unwrap(), 4096);
    b
}

// ---------------------------------------------------------------------------
// Reading

#[test]
fn the_audit_accepts_the_built_volume() {
    let m = sample_volume();
    let a = audit(&m);
    assert_eq!(a.state, f::STATE_CLEAN);
    assert_eq!(a.map.len(), 9);
}

#[test]
fn geometry_super_block_and_configuration_are_read() {
    let m = sample_volume();
    let v = open(&m, false).unwrap();
    let i = v.info();
    assert_eq!((i.geometry_version, i.state, i.nonce), (5, f::STATE_CLEAN, NONCE));
    assert_eq!((i.logical_blocks, i.physical_blocks, i.slab_blocks, i.slab_data_blocks), (LOGICAL, TOTAL, SLAB, DATA_BLOCKS));
    assert_eq!((i.slab_count, i.root_count, i.recovery_journal_blocks, i.slab_journal_blocks), (SLABS, ROOTS, RJ, JN));
    assert_eq!((i.logical_blocks_used, i.block_map_data_blocks, i.journal_start), (9, 9, 1));
    assert_eq!(v.logical_bytes(), LOGICAL * 4096);
    // Geometry version 4 (no bio offset) reads the same.
    let mut g4 = geometry();
    g4.version = 4;
    m.put(0, &g4.encode());
    assert_eq!(open(&m, false).unwrap().info().geometry_version, 4);
}

#[test]
fn logical_blocks_read_through_the_block_map() {
    let m = sample_volume();
    let v = open(&m, false).unwrap();
    for (lbn, seed) in [(1u64, 1u32), (2, 2), (3, 3), (900, 900), (3300, 3300)] {
        assert_eq!(read_lbn(&v, lbn), pattern(4096, seed), "lbn {lbn}");
        assert!(matches!(v.locate(lbn).unwrap(), Location::Block(_)));
    }
    // Compressed fragments: three blocks in one packed block.
    let mut pbns = BTreeSet::new();
    for (slot, lbn) in [10u64, 11, 12].iter().enumerate() {
        assert_eq!(read_lbn(&v, *lbn), squashy(slot as u8 + 1), "lbn {lbn}");
        match v.locate(*lbn).unwrap() {
            Location::Fragment { pbn, slot: s } => {
                assert_eq!(s as usize, slot);
                pbns.insert(pbn);
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(pbns.len(), 1);
    // Zero mapping, never written, and past a leaf page nobody made.
    assert_eq!(v.locate(20).unwrap(), Location::Zero);
    assert_eq!(read_lbn(&v, 20), vec![0u8; 4096]);
    for lbn in [0u64, 4, 5000, 19_999] {
        assert_eq!(v.locate(lbn).unwrap(), Location::Unmapped);
        assert_eq!(read_lbn(&v, lbn), vec![0u8; 4096]);
    }
    // A read across blocks, and the end of the volume.
    let mut b = vec![0u8; 5000];
    assert_eq!(v.read(4096 + 100, &mut b).unwrap(), 5000);
    let mut want = pattern(4096, 1)[100..].to_vec();
    want.extend(&pattern(4096, 2)[..5000 - want.len()]);
    assert_eq!(b, want);
    let mut tail = vec![0u8; 10];
    assert_eq!(v.read(LOGICAL * 4096 - 4, &mut tail).unwrap(), 4);
    assert_eq!(v.read(LOGICAL * 4096, &mut tail).unwrap(), 0);
}

#[test]
fn damaged_structures_are_errors_not_panics() {
    let m = sample_volume();
    let sb_at = SUPER_AT * 4096;
    let x = m.fork();
    for (base, len) in [(0u64, 128usize), (sb_at, 460), (BM_AT * 4096, 200), (RJ_AT * 4096, 64)] {
        for i in 0..len {
            for bit in [0x01u8, 0x80] {
                let at = base + i as u64;
                let orig = x.get(at, 1);
                x.put(at, &[orig[0] ^ bit]);
                if let Ok(v) = open(&x, false) {
                    for lbn in [0u64, 1, 10, 900, 3300, 19_999] {
                        let mut buf = vec![0u8; 4096];
                        let _ = v.read(lbn * 4096, &mut buf);
                        let _ = v.locate(lbn);
                    }
                }
                x.put(at, &orig);
            }
        }
    }
    // A device too small for the volume it claims.
    let small = Mem::from_bytes(m.get(0, (TOTAL as usize - 10) * 4096));
    assert!(open(&small, false).is_err());
    // Not a VDO volume at all.
    assert!(open(&Mem::new(1 << 20), false).is_err());
    // A tree entry that points outside the slabs.
    let x = m.fork();
    let mut page = x.block(BM_AT + slots_of(1).0);
    page[36 + 5 * slots_of(1).1[4]..36 + 5 * slots_of(1).1[4] + 5].copy_from_slice(&[0x01, 0x05, 0, 0, 0]);
    x.put((BM_AT + slots_of(1).0) * 4096, &page);
    let v = open(&x, false).unwrap();
    assert!(v.locate(1).is_err());
}

// ---------------------------------------------------------------------------
// The recovery journal over a dirty volume

fn journal_block(seq: u64, meta: u8, entries: &[f::JournalEntry]) -> Vec<u8> {
    let mut blk = vec![0u8; 4096];
    let check = ((seq / RJ) & 0x7F) as u8 | 0x80;
    let h = f::JournalHeader {
        block_map_head: 1,
        slab_journal_head: 1,
        sequence: seq,
        nonce: NONCE,
        metadata_type: meta,
        entry_count: entries.len() as u16,
        check_byte: check,
        recovery_count: 0,
        ..Default::default()
    };
    f::put_journal_header(&mut blk, &h);
    let (size, per) = if meta == 3 { (16usize, 31usize) } else { (11, 46) };
    for (s, chunk) in entries.chunks(per).enumerate() {
        let base = (s + 1) * 512;
        blk[base] = check;
        blk[base + 1] = 0;
        blk[base + 2] = chunk.len() as u8;
        for (i, e) in chunk.iter().enumerate() {
            let at = base + 3 + i * size;
            if meta == 3 {
                f::pack_journal_entry(e, &mut blk[at..at + 16]);
            } else {
                blk[at] = 1 | ((e.slot & 0x3F) << 2) as u8;
                blk[at + 1] = (e.slot >> 6) as u8 | (((e.slot_pbn >> 32) as u8) << 4);
                blk[at + 2..at + 6].copy_from_slice(&(e.slot_pbn as u32).to_le_bytes());
                f::pack_entry(e.mapping, &mut blk[at + 6..at + 11]);
            }
        }
    }
    blk
}

#[test]
fn a_dirty_volume_reads_as_its_recovery_journal_says_and_is_recovered_for_writing() {
    let mut b = Builder::new();
    b.data(1, &pattern(4096, 1));
    b.data(2, &pattern(4096, 2));
    // lbn 40 is mapped to zeros and lbn 2 to data on disk; the journal
    // remaps both to a block the block map pages do not know about yet.
    b.zero(40);
    let new_pbn = DEPOT_AT + 100;
    b.mem.put(new_pbn * 4096, &pattern(4096, 77));
    let mem = b.finish(f::STATE_DIRTY);
    let new = f::Mapping { pbn: new_pbn, state: 1 };
    let entry = |lbn: u64| {
        let (root, s) = slots_of(lbn);
        let mut parent = BM_AT + root;
        for level in (1..=4).rev() {
            parent = f::page_entry(&mem.block(parent), s[level]).pbn;
        }
        f::JournalEntry { operation: f::OP_DATA, slot_pbn: parent, slot: s[0] as u16, mapping: new, unmapping: f::Mapping::UNMAPPED }
    };
    mem.put((RJ_AT + 1) * 4096, &journal_block(1, 3, &[entry(40), entry(2)]));
    let v = open(&mem, false).unwrap();
    assert_eq!(v.info().state, f::STATE_DIRTY);
    assert_eq!(read_lbn(&v, 40), pattern(4096, 77));
    assert_eq!(read_lbn(&v, 2), pattern(4096, 77));
    assert_eq!(read_lbn(&v, 1), pattern(4096, 1));
    let scan = v.journal().unwrap();
    assert_eq!((scan.head, scan.entries.len()), (1, 2));
    // Opened for writing it is recovered first: the block map takes the
    // journal's entries, the counts are made again, the volume is clean.
    let rec = mem.fork();
    {
        let w = open(&rec, true).unwrap();
        assert_eq!(w.info().state, f::STATE_CLEAN);
        assert_eq!(w.info().complete_recoveries, 1);
        assert_eq!(read_lbn(&w, 40), pattern(4096, 77));
        w.write(5 * 4096, &pattern(4096, 5)).unwrap();
        w.flush().unwrap();
    }
    let a = audit(&rec);
    assert_eq!(a.state, f::STATE_CLEAN);
    assert_eq!(a.map[&2].0, new_pbn);
    assert_eq!(a.map[&40].0, new_pbn);
    // A torn sector does not count.
    let mut torn = journal_block(1, 3, &[entry(40), entry(2)]);
    torn[512] = 0;
    mem.put((RJ_AT + 1) * 4096, &torn);
    let v = open(&mem, false).unwrap();
    assert_eq!(read_lbn(&v, 40), vec![0u8; 4096]);
    assert_eq!(read_lbn(&v, 2), pattern(4096, 2));
    // An old-format journal is read the way a rebuild reads it.
    mem.put((RJ_AT + 1) * 4096, &journal_block(1, 1, &[entry(40)]));
    let v = open(&mem, false).unwrap();
    assert_eq!(read_lbn(&v, 40), pattern(4096, 77));
    drop(v);
    drop(open(&mem, true).unwrap());
    let a = audit(&mem);
    assert_eq!(a.map[&40].0, new_pbn);
}

// ---------------------------------------------------------------------------
// Writing

/// The model of what the volume holds, block by block.
struct Model(BTreeMap<u64, Vec<u8>>);

impl Model {
    fn of(m: &Mem) -> Model {
        let v = open(m, false).unwrap();
        Model(audit(m).map.keys().map(|&l| (l, read_lbn(&v, l))).collect())
    }
    fn write(&mut self, off: u64, data: &[u8]) {
        for (i, b) in data.iter().enumerate() {
            let pos = off + i as u64;
            self.0.entry(pos / 4096).or_insert_with(|| vec![0; 4096])[(pos % 4096) as usize] = *b;
        }
    }
    fn check(&self, m: &Mem) {
        let v = open(m, false).unwrap();
        for (l, d) in &self.0 {
            assert_eq!(&read_lbn(&v, *l), d, "lbn {l}");
        }
    }
}

#[test]
fn writes_allocate_journal_and_leave_a_consistent_volume() {
    let m = sample_volume();
    let mut model = Model::of(&m);
    let v = open(&m, true).unwrap();
    let mut put = |off: u64, d: &[u8]| {
        v.write(off, d).unwrap();
        model.write(off, d);
    };
    // Overwrite, new blocks in an existing leaf, a block in a leaf that
    // does not exist yet (new tree pages), a partial write into a
    // compressed block, zeros over data, a write that spans blocks.
    put(1 * 4096, &pattern(4096, 101));
    put(4 * 4096, &pattern(4096, 104));
    put(7000 * 4096, &pattern(4096, 7000));
    put(11 * 4096 + 50, &pattern(100, 111));
    put(2 * 4096, &vec![0u8; 4096]);
    put(3 * 4096 + 4000, &pattern(5000, 33));
    put(19_999 * 4096, &pattern(4096, 19));
    v.flush().unwrap();
    model.check(&m);
    let a = audit(&m);
    assert_eq!(a.state, f::STATE_CLEAN);
    // Everything the model has, the audit's map has (zero writes map to
    // the zero block, which is mapped).
    for l in model.0.keys() {
        assert!(a.map.contains_key(l), "lbn {l} lost");
    }
    drop(v);
    // A fresh open reads it all back and the journal start moved.
    let again = open(&m, false).unwrap();
    assert!(again.info().journal_start > 1);
    model.check(&m);
    // A write that changes nothing writes nothing.
    let w = m.writes();
    let v = open(&m, true).unwrap();
    v.write(1 * 4096, &pattern(4096, 101)).unwrap();
    v.flush().unwrap();
    assert_eq!(m.writes(), w);
}

#[test]
fn many_transactions_wrap_the_journals_and_fill_slabs() {
    let m = sample_volume();
    let mut model = Model::of(&m);
    let v = open(&m, true).unwrap();
    // 120 single block transactions: the slab journals (8 blocks) and the
    // recovery journal (64 blocks) both wrap.
    for i in 0..120u64 {
        let lbn = 100 + (i * 37) % 60;
        let d = pattern(4096, 5000 + i as u32);
        v.write(lbn * 4096, &d).unwrap();
        model.write(lbn * 4096, &d);
        v.flush().unwrap();
    }
    model.check(&m);
    audit(&m);
    // One big batch: more blocks than a slab holds, so slabs 1 and 2 are
    // used (blank slabs get all their reference blocks).
    let mut blob = Vec::new();
    for i in 0..700u32 {
        blob.extend(pattern(4096, 9000 + i));
    }
    v.write(1000 * 4096, &blob).unwrap();
    model.write(1000 * 4096, &blob);
    v.flush().unwrap();
    model.check(&m);
    let a = audit(&m);
    assert!(a.map.len() >= 700);
    let slab_used: BTreeSet<u64> = a.map.values().filter(|(p, _)| *p >= DEPOT_AT).map(|(p, _)| (p - DEPOT_AT) / SLAB).collect();
    assert!(slab_used.len() >= 2, "{slab_used:?}");
    // Overwrite them all: the old blocks are freed, counts stay exact.
    let mut blob2 = Vec::new();
    for i in 0..700u32 {
        blob2.extend(pattern(4096, 12000 + i));
    }
    v.write(1000 * 4096, &blob2).unwrap();
    model.write(1000 * 4096, &blob2);
    v.flush().unwrap();
    model.check(&m);
    audit(&m);
    // Writing zeros everywhere frees the data again.
    v.write(1000 * 4096, &vec![0u8; 700 * 4096]).unwrap();
    v.flush().unwrap();
    let a = audit(&m);
    assert!(a.map.get(&1500).is_some_and(|x| x.0 == 0));
}

#[test]
fn a_full_volume_refuses_cleanly() {
    let m = sample_volume();
    let v = open(&m, true).unwrap();
    // 6 slabs of 503 blocks: far fewer than 4000 distinct blocks fit.
    let mut err = None;
    for i in 0..4000u64 {
        if let Err(e) = v.write((100 + i) * 4096, &pattern(4096, 20_000 + i as u32)).and_then(|_| if i % 100 == 99 { v.flush() } else { Ok(()) }) {
            err = Some(e);
            break;
        }
    }
    assert!(err.is_some(), "the volume cannot hold 4000 more blocks");
    let _ = v.flush();
    drop(v);
    // Whatever was committed is consistent, or the volume says so.
    let st = open(&m, false).unwrap().info().state;
    if st == f::STATE_CLEAN {
        audit(&m);
    }
}

#[test]
fn a_read_only_open_refuses_writes_and_a_bad_write_is_an_error() {
    let m = sample_volume();
    let v = open(&m, false).unwrap();
    let e = v.write(0, &[1, 2, 3]).unwrap_err();
    assert!(matches!(e, FsError::WriteRefused(_)), "{e}");
    let v = open(&m, true).unwrap();
    assert!(v.write(LOGICAL * 4096 - 2, &[1, 2, 3]).is_err());
    // A slab journal of one block cannot hold a head and a tail; four
    // blocks are fine.
    for (blocks, ok) in [(1u64, false), (4, true)] {
        let x = m.fork();
        let mut sb = superblock(f::STATE_CLEAN, 9, 9, 1);
        sb.config.slab_journal_blocks = blocks;
        sb.depot.slab_config.slab_journal_blocks = blocks;
        sb.depot.slab_config.data_blocks = SLAB - blocks - 1;
        x.put(SUPER_AT * 4096, &sb.encode());
        let r = open(&x, true);
        assert_eq!(r.is_ok(), ok, "{blocks} blocks");
        if !ok {
            assert!(matches!(r.err(), Some(FsError::WriteRefused(_))));
        }
    }
    // A slab left dirty in the summary is recovered at open.
    let x = m.fork();
    x.put(SUM_AT * 4096 + 2, &[3, 0x80 | 0x40 | 5]);
    drop(open(&x, true).unwrap());
    audit(&x);
}

#[test]
fn compressible_blocks_share_compressed_blocks_and_discards_unmap() {
    let m = sample_volume();
    let v = open(&m, true).unwrap();
    let mut model = Model::of(&m);
    for i in 0..40u64 {
        let d = squashy(i as u8);
        v.write((200 + i) * 4096, &d).unwrap();
        model.write((200 + i) * 4096, &d);
    }
    v.flush().unwrap();
    model.check(&m);
    let a = audit(&m);
    let frags = a.map.values().filter(|(_, st)| *st >= 2).count();
    assert!(frags >= 40, "{frags}");
    // Several blocks share one physical block, each slot counted.
    let mut per: BTreeMap<u64, usize> = BTreeMap::new();
    for (p, st) in a.map.values().filter(|(_, st)| *st >= 2) {
        let _ = st;
        *per.entry(*p).or_default() += 1;
    }
    assert!(per.values().any(|&n| n >= 5), "{per:?}");
    // Overwrite one fragment, and a discard of a range with a partial
    // block at each end.
    v.write(205 * 4096, &pattern(4096, 5)).unwrap();
    model.write(205 * 4096, &pattern(4096, 5));
    v.flush().unwrap();
    model.check(&m);
    audit(&m);
    v.discard(210 * 4096 + 100, 10 * 4096).unwrap();
    v.flush().unwrap();
    let a = audit(&m);
    for l in 211..220u64 {
        assert!(!a.map.contains_key(&l), "lbn {l} still mapped");
        assert_eq!(v.locate(l).unwrap(), Location::Unmapped);
        assert_eq!(read_lbn(&v, l), vec![0u8; 4096]);
    }
    let first = read_lbn(&v, 210);
    assert_eq!(&first[..100], &squashy(10)[..100]);
    assert!(first[100..].iter().all(|&b| b == 0));
    assert!(read_lbn(&v, 220)[..100].iter().all(|&b| b == 0) && read_lbn(&v, 220)[100..] == squashy(20)[100..]);
}

#[test]
fn a_volume_needing_a_rebuild_is_rebuilt_from_the_block_map() {
    for state in [f::STATE_READ_ONLY, f::STATE_FORCE_REBUILD, f::STATE_REBUILD_FOR_UPGRADE, f::STATE_RECOVERING, f::STATE_REPLAYING] {
        let m = sample_volume();
        let mut sb = f::parse_super_block(&m.block(SUPER_AT), &geometry()).unwrap();
        sb.state = state;
        sb.journal.logical_blocks_used = 123;
        sb.journal.block_map_data_blocks = 77;
        m.put(SUPER_AT * 4096, &sb.encode());
        // Damage the counts and put a nonsense entry in a leaf page.
        m.put((DEPOT_AT + DATA_BLOCKS) * 4096, &vec![0x55u8; 4096]);
        let (root, s) = slots_of(1);
        let mut parent = BM_AT + root;
        for level in (1..=4).rev() {
            parent = f::page_entry(&m.block(parent), s[level]).pbn;
        }
        let mut leaf = m.block(parent);
        f::set_page_entry(&mut leaf, 700, f::Mapping { pbn: 3, state: 1 });
        m.put(parent * 4096, &leaf);
        let v = open(&m, true).unwrap();
        assert_eq!(v.info().state, f::STATE_CLEAN);
        drop(v);
        let a = audit(&m);
        assert!(!a.map.contains_key(&700));
        assert_eq!(a.map.len(), 9);
        let v = open(&m, false).unwrap();
        assert_eq!(read_lbn(&v, 2), pattern(4096, 2));
        assert_eq!(read_lbn(&v, 11), squashy(2));
        let i = v.info();
        assert_eq!(i.read_only_recoveries + i.complete_recoveries, 1);
    }
}

// ---------------------------------------------------------------------------
// Power cuts

fn scenario(v: &VdoVolume) -> Vec<(u64, Vec<u8>)> {
    let writes: Vec<(u64, Vec<u8>)> = vec![
        (1 * 4096, pattern(4096, 501)),
        (2 * 4096, vec![0u8; 4096]),
        (11 * 4096 + 50, pattern(100, 502)),
        (20 * 4096, pattern(4096, 503)),
        (5000 * 4096, pattern(4096, 504)),
        (13 * 4096, pattern(4096, 505)),
    ];
    for (off, d) in &writes {
        let _ = v.write(*off, d);
    }
    let _ = v.flush();
    writes
}

#[test]
fn a_power_cut_at_any_write_leaves_each_block_old_or_new_and_a_recoverable_volume() {
    let base = sample_volume();
    let touched = [1u64, 2, 11, 20, 5000, 13];
    // The whole run, to count its writes and learn the new contents.
    let full = base.fork();
    let before = {
        let v = open(&base, false).unwrap();
        touched.iter().map(|&l| (l, read_lbn(&v, l))).collect::<BTreeMap<_, _>>()
    };
    let total = {
        let v = open(&full, true).unwrap();
        scenario(&v);
        full.writes()
    };
    audit(&full);
    let after = {
        let v = open(&full, false).unwrap();
        touched.iter().map(|&l| (l, read_lbn(&v, l))).collect::<BTreeMap<_, _>>()
    };
    assert_ne!(before, after);
    assert!(total > 20, "{total}");
    let mut saw_dirty = false;
    for k in 0..=total as i64 + 2 {
        let m = base.fork();
        m.power_after(k);
        {
            let v = open(&m, true).unwrap();
            scenario(&v);
        }
        let cut = Mem::from_bytes(m.bytes());
        let v = open(&cut, false).unwrap_or_else(|e| panic!("cut after {k} writes: {e}"));
        let st = v.info().state;
        let now: BTreeMap<u64, Vec<u8>> = touched.iter().map(|&l| (l, read_lbn(&v, l))).collect();
        for l in touched {
            assert!(now[&l] == before[&l] || now[&l] == after[&l], "cut after {k} writes: lbn {l} is neither old nor new");
        }
        // The untouched data never moves.
        assert_eq!(read_lbn(&v, 900), pattern(4096, 900));
        assert_eq!(read_lbn(&v, 10), squashy(1));
        if st == f::STATE_CLEAN {
            audit(&cut);
            assert!(now == before || now == after, "cut after {k}: clean but half done");
        } else {
            saw_dirty = true;
            assert_eq!(st, f::STATE_DIRTY);
            // Opened for writing it is recovered: clean, consistent, and
            // every block still old or new.
            let rec = cut.fork();
            drop(open(&rec, true).unwrap_or_else(|e| panic!("cut after {k} writes: recovery: {e}")));
            audit(&rec);
            let v = open(&rec, false).unwrap();
            for l in touched {
                let d = read_lbn(&v, l);
                assert!(d == before[&l] || d == after[&l], "cut after {k} writes: lbn {l} after recovery");
            }
            assert_eq!(read_lbn(&v, 900), pattern(4096, 900));
        }
        if k >= total as i64 {
            assert_eq!(now, after);
            assert_eq!(st, f::STATE_CLEAN);
        }
    }
    assert!(saw_dirty);
}

// ---------------------------------------------------------------------------
// A VDO pool in a volume group

const EXT: u64 = 64;
const PE_START: u64 = 2048;
const DATA0: u64 = PE_START * 512;
const MDA_OFF: u64 = 4096;
const MDA_SIZE: u64 = 1_044_480;
const PV_EXTENTS: u64 = 420;
const VDATA_EXTENTS: u64 = (TOTAL * 4096).div_ceil(EXT * 512);

fn lvm_crc(mut c: u32, data: &[u8]) -> u32 {
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    c
}

fn dashed(u: &str) -> String {
    let mut out = String::new();
    let mut at = 0;
    for (i, n) in [6, 4, 4, 4, 4, 4, 6].iter().enumerate() {
        if i > 0 {
            out.push('-');
        }
        out.push_str(&u[at..at + n]);
        at += n;
    }
    out
}

fn lv_text(name: &str, visible: bool, seg: &str, count: u64) -> String {
    format!(
        "\n\t\t{name} {{\n\t\t\tid = \"lvid-{name}\"\n\t\t\tstatus = [\"READ\", \"WRITE\"{}]\n\t\t\tflags = []\n\t\t\tsegment_count = 1\n\n\t\t\tsegment1 {{\n\t\t\t\tstart_extent = 0\n\t\t\t\textent_count = {count}\n\t\t\t\t{seg}\n\t\t\t}}\n\t\t}}\n",
        if visible { ", \"VISIBLE\"" } else { "" }
    )
}

/// A physical volume holding `vdo` as the data of a pool, and the volume
/// group text with the pool and one `vdo` volume (8 extents, 2 extents and
/// 16 sectors into the logical space, which is logical block 18).
fn pool_pv(vdo: &Mem) -> Mem {
    let size = PE_START * 512 + PV_EXTENTS * EXT * 512;
    let pv = Mem::new(size as usize);
    let uuid = format!("pvuuid{:026}", 0);
    let mut sec = [0u8; 512];
    sec[0..8].copy_from_slice(b"LABELONE");
    sec[8..16].copy_from_slice(&1u64.to_le_bytes());
    sec[20..24].copy_from_slice(&32u32.to_le_bytes());
    sec[24..32].copy_from_slice(b"LVM2 001");
    sec[32..64].copy_from_slice(uuid.as_bytes());
    sec[64..72].copy_from_slice(&size.to_le_bytes());
    let mut at = 72;
    for (o, s) in [(DATA0, 0u64), (0, 0), (MDA_OFF, MDA_SIZE), (0, 0)] {
        sec[at..at + 8].copy_from_slice(&o.to_le_bytes());
        sec[at + 8..at + 16].copy_from_slice(&s.to_le_bytes());
        at += 16;
    }
    let crc = lvm_crc(0xf597_a6cf, &sec[20..]);
    sec[16..20].copy_from_slice(&crc.to_le_bytes());
    pv.put(512, &sec);
    let text = format!(
        "contents = \"Text Format Volume Group\"\nversion = 1\n\ndescription = \"\"\n\ncreation_host = \"test\"\ncreation_time = 1700000000\n\nvgv {{\n\tid = \"{}\"\n\tseqno = 1\n\tformat = \"lvm2\"\n\tstatus = [\"RESIZEABLE\", \"READ\", \"WRITE\"]\n\tflags = []\n\textent_size = {EXT}\n\tmax_lv = 0\n\tmax_pv = 0\n\tmetadata_copies = 0\n\n\tphysical_volumes {{\n\n\t\tpv0 {{\n\t\t\tid = \"{}\"\n\t\t\tdevice = \"/dev/test\"\n\n\t\t\tstatus = [\"ALLOCATABLE\"]\n\t\t\tflags = []\n\t\t\tdev_size = {}\n\t\t\tpe_start = {PE_START}\n\t\t\tpe_count = {PV_EXTENTS}\n\t\t}}\n\t}}\n\n\tlogical_volumes {{\n{}{}{}\t}}\n}}\n",
        dashed(&format!("vguuid{:026}", 1)),
        dashed(&uuid),
        size / 512,
        lv_text("vpool", true, &format!("type = \"vdo-pool\"\n\t\t\t\tdata = \"vpool_vdata\"\n\t\t\t\theader_size = 16\n\t\t\t\tvirtual_extents = 100"), VDATA_EXTENTS),
        lv_text("vpool_vdata", false, &format!("type = \"striped\"\n\t\t\t\tstripe_count = 1\n\n\t\t\t\tstripes = [\"pv0\", 0]"), VDATA_EXTENTS),
        lv_text("vdo0", true, "type = \"vdo\"\n\t\t\t\tvdo_pool = \"vpool\"\n\t\t\t\tvdo_offset = 2", 8),
    );
    let mut bytes = text.into_bytes();
    bytes.push(0);
    let mut h = [0u8; 512];
    h[4..20].copy_from_slice(b" LVM2 x[5A%r0N*>");
    h[20..24].copy_from_slice(&1u32.to_le_bytes());
    h[24..32].copy_from_slice(&MDA_OFF.to_le_bytes());
    h[32..40].copy_from_slice(&MDA_SIZE.to_le_bytes());
    pv.put(MDA_OFF + 512, &bytes);
    h[40..48].copy_from_slice(&512u64.to_le_bytes());
    h[48..56].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
    h[56..60].copy_from_slice(&lvm_crc(0xf597_a6cf, &bytes).to_le_bytes());
    let crc = lvm_crc(0xf597_a6cf, &h[4..]);
    h[0..4].copy_from_slice(&crc.to_le_bytes());
    pv.put(MDA_OFF, &h);
    pv.put(DATA0, &vdo.bytes());
    pv
}

/// The pool volume: logical blocks 18 and up are what `vdo0` shows.
fn pool_volume() -> Mem {
    let mut b = Builder::new();
    b.data(18, &pattern(4096, 18));
    b.data(19, &pattern(4096, 19));
    b.compressed(&[(20, squashy(4)), (21, squashy(5))]);
    b.zero(22);
    b.finish(f::STATE_CLEAN)
}

fn vdo_of(pv: &Mem) -> Mem {
    Mem::from_bytes(pv.get(DATA0, (TOTAL * 4096) as usize))
}

fn read_all(src: &dyn DiskSource) -> Vec<u8> {
    let n = src.size().unwrap() as usize;
    let mut v = vec![0u8; n];
    read_exact_at(src, 0, &mut v).unwrap();
    v
}

#[test]
fn a_vdo_logical_volume_is_a_window_of_the_pool() {
    let pv = pool_pv(&pool_volume());
    let vgs = assemble(pvs_on(&share(Box::new(pv.clone())), "img0"));
    let vg = vgs.iter().find(|g| g.name() == "vgv").expect("volume group");
    let lvs = vg.lvs();
    let names: Vec<&str> = lvs.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, ["vdo0"], "the pool is not a data volume");
    assert_eq!(lvs[0].kind, "vdo");
    assert!(lvs[0].unsupported.is_none(), "{:?}", lvs[0].unsupported);
    assert_eq!(lvs[0].size, 8 * EXT * 512);
    let src = vg.open_lv("vdo0", false).unwrap();
    let all = read_all(&src);
    assert_eq!(&all[..4096], &pattern(4096, 18)[..]);
    assert_eq!(&all[4096..8192], &pattern(4096, 19)[..]);
    assert_eq!(&all[8192..12288], &squashy(4)[..]);
    assert_eq!(&all[12288..16384], &squashy(5)[..]);
    assert!(all[16384..].iter().all(|&b| b == 0));
    // The pool itself holds no filesystem.
    assert!(vg.open_lv("vpool", false).is_err());
    // Write through the logical volume, flush, and read it back from a
    // fresh assembly of the same bytes.
    let w = vg.open_lv("vdo0", true).unwrap();
    let mut model = all.clone();
    let patch = pattern(6000, 61);
    w.try_write(3000, &patch).unwrap();
    model[3000..9000].copy_from_slice(&patch);
    let blob = pattern(4096, 62);
    w.try_write(20 * 4096, &blob).unwrap();
    model[20 * 4096..21 * 4096].copy_from_slice(&blob);
    w.flush().unwrap();
    let a = audit(&vdo_of(&pv));
    assert_eq!(a.state, f::STATE_CLEAN);
    let vgs2 = assemble(pvs_on(&share(Box::new(Mem::from_bytes(pv.bytes()))), "img0"));
    let src2 = vgs2[0].open_lv("vdo0", false).unwrap();
    assert_eq!(read_all(&src2), model);
}

#[test]
fn a_dirty_pool_is_read_then_recovered_when_opened_for_writing() {
    let mut b = Builder::new();
    b.data(18, &pattern(4096, 18));
    let pv = pool_pv(&b.finish(f::STATE_DIRTY));
    let vgs = assemble(pvs_on(&share(Box::new(pv.clone())), "img0"));
    let vg = &vgs[0];
    let src = vg.open_lv("vdo0", false).unwrap();
    assert_eq!(&read_all(&src)[..4096], &pattern(4096, 18)[..]);
    // Opened for writing it is recovered.
    let w = vg.open_lv("vdo0", true).unwrap();
    assert_eq!(&read_all(&w)[..4096], &pattern(4096, 18)[..]);
    assert_eq!(audit(&vdo_of(&pv)).state, f::STATE_CLEAN);
}

// ---------------------------------------------------------------------------
// Images made by the kernel (fixtures/vdo, made separately)

#[test]
fn images_made_by_the_kernel_read_as_the_kernel_reads_them() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vdo");
    let Ok(expect) = std::fs::read_to_string(dir.join("EXPECT")) else {
        crate::strict::missing("fixtures/vdo");
        return;
    };
    // EXPECT: case vg lv size sha256; <case>.pv<N>.img.gz are the physical
    // volumes of the case.
    let mut cases: Vec<String> = expect.lines().filter_map(|l| l.split(' ').next().map(str::to_string)).collect();
    cases.dedup();
    let mut checked = 0;
    for case in cases {
        let mut pvs = Vec::new();
        for n in 0..4 {
            let gz = dir.join(format!("{case}.pv{n}.img.gz"));
            if !gz.exists() {
                continue;
            }
            let out = std::process::Command::new("gzip").args(["-dc", gz.to_str().unwrap()]).output().unwrap();
            assert!(out.status.success());
            pvs.extend(pvs_on(&share(Box::new(Mem::from_bytes(out.stdout))), &format!("{case}-{n}")));
        }
        let groups = assemble(pvs);
        for line in expect.lines().filter(|l| l.starts_with(&format!("{case} "))) {
            let f: Vec<&str> = line.split(' ').collect();
            let vg = groups.iter().find(|g| g.name() == f[1]).unwrap_or_else(|| panic!("{case}: group {}", f[1]));
            let src = vg.open_lv(f[2], false).unwrap_or_else(|e| panic!("{case}/{}: {e}", f[2]));
            assert_eq!(src.size().unwrap().to_string(), f[3], "{case}/{}: size", f[2]);
            let data = read_all(&src);
            let sha = rawfscore::crypto::hash::digest(rawfscore::crypto::hash::HashAlg::Sha256, &data);
            let hex: String = sha.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, f[4], "{case}/{}: content", f[2]);
            checked += 1;
        }
    }
    assert!(checked > 0);
}
