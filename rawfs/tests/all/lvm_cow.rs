//! LVM2 volumes that need more than a table of extents: old-style snapshots
//! and their origins (dm-snapshot), `cache` and `cache-pool` (dm-cache),
//! `writecache` (dm-writecache) and `integrity` (dm-integrity).
//!
//! Every structure is built here, byte by byte, from the formats (own
//! encoders and an independent CRC, nothing of the engine), in memory; the
//! images made by real LVM2 and the kernel (`fixtures/lvm_cow`) are the judge
//! when they exist and their test skips when they do not.

use rawfscore::disk::DiskSource;
use rawfscore::fs_core::FsError;
use rawfscore::vdev_lvm::{Vg, assemble, pvs_on, share};
use sha2::{Digest, Sha256};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// An in-memory device, the container (one physical volume) and its text

#[derive(Clone)]
struct Mem(Arc<Mutex<Vec<u8>>>);

impl Mem {
    fn new(size: usize) -> Mem {
        Mem(Arc::new(Mutex::new(vec![0; size])))
    }
    fn put(&self, at: u64, data: &[u8]) {
        self.0.lock().unwrap()[at as usize..at as usize + data.len()].copy_from_slice(data);
    }
    fn get(&self, at: u64, len: usize) -> Vec<u8> {
        self.0.lock().unwrap()[at as usize..at as usize + len].to_vec()
    }
}

impl DiskSource for Mem {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let g = self.0.lock().unwrap();
        if offset as usize >= g.len() {
            return Ok(0);
        }
        let n = buf.len().min(g.len() - offset as usize);
        buf[..n].copy_from_slice(&g[offset as usize..offset as usize + n]);
        Ok(n)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<usize> {
        let mut g = self.0.lock().unwrap();
        if offset as usize + buf.len() > g.len() {
            return Err(io::Error::other("past the end"));
        }
        g[offset as usize..offset as usize + buf.len()].copy_from_slice(buf);
        Ok(buf.len())
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.0.lock().unwrap().len() as u64)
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

const EXT: u64 = 64;
const EXT_BYTES: u64 = EXT * 512;
const PE_START: u64 = 2048;
const DATA0: u64 = PE_START * 512;
const MDA_OFF: u64 = 4096;
const MDA_SIZE: u64 = 1_044_480;

fn lvm_crc(mut c: u32, data: &[u8]) -> u32 {
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    c
}

fn crc32c_raw(mut c: u32, data: &[u8]) -> u32 {
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0x82F6_3B78 } else { c >> 1 };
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

/// The container: one physical volume `pv0` holding logical volumes laid out
/// one after the other, and the text that says so.
struct Img {
    mem: Mem,
    vg: String,
    id: u32,
    pe: u64,
    next: u64,
    lvs: String,
}

impl Img {
    fn new(vg: &str, id: u32, pe: u64) -> Img {
        let size = PE_START * 512 + pe * EXT_BYTES;
        let mem = Mem::new(size as usize);
        let mut sec = [0u8; 512];
        sec[0..8].copy_from_slice(b"LABELONE");
        sec[8..16].copy_from_slice(&1u64.to_le_bytes());
        sec[20..24].copy_from_slice(&32u32.to_le_bytes());
        sec[24..32].copy_from_slice(b"LVM2 001");
        sec[32..64].copy_from_slice(format!("pvuuid{:026}", id).as_bytes());
        sec[64..72].copy_from_slice(&size.to_le_bytes());
        let mut at = 72;
        for (o, s) in [(DATA0, 0u64), (0, 0), (MDA_OFF, MDA_SIZE), (0, 0)] {
            sec[at..at + 8].copy_from_slice(&o.to_le_bytes());
            sec[at + 8..at + 16].copy_from_slice(&s.to_le_bytes());
            at += 16;
        }
        let crc = lvm_crc(0xf597_a6cf, &sec[20..]);
        sec[16..20].copy_from_slice(&crc.to_le_bytes());
        mem.put(512, &sec);
        Img { mem, vg: vg.to_string(), id, pe, next: 0, lvs: String::new() }
    }

    fn lv(&mut self, name: &str, visible: bool, segs: &str, count: usize) {
        self.lvs.push_str(&format!(
            "\n\t\t{name} {{\n\t\t\tid = \"lvid-{name}\"\n\t\t\tstatus = [\"READ\", \"WRITE\"{}]\n\t\t\tflags = []\n\t\t\tsegment_count = {count}\n{segs}\t\t}}\n",
            if visible { ", \"VISIBLE\"" } else { "" },
        ));
    }

    fn seg(i: usize, start: u64, count: u64, body: &str) -> String {
        format!("\n\t\t\tsegment{i} {{\n\t\t\t\tstart_extent = {start}\n\t\t\t\textent_count = {count}\n\t\t\t\t{body}\n\t\t\t}}\n")
    }

    /// A linear volume of `extents` extents; returns where it is in the image.
    fn linear(&mut self, name: &str, visible: bool, extents: u64) -> u64 {
        let first = self.next;
        self.next += extents;
        assert!(self.next <= self.pe, "the physical volume is too small");
        let body = format!("type = \"striped\"\n\t\t\t\tstripe_count = 1\n\n\t\t\t\tstripes = [\"pv0\", {first}]");
        let s = Img::seg(1, 0, extents, &body);
        self.lv(name, visible, &s, 1);
        DATA0 + first * EXT_BYTES
    }

    /// A volume of one segment that maps no extent of its own.
    fn virt(&mut self, name: &str, visible: bool, extents: u64, body: &str) {
        let s = Img::seg(1, 0, extents, body);
        self.lv(name, visible, &s, 1);
    }

    fn text(&self) -> String {
        format!(
            "# Generated by LVM2 version 2.03.11(2) (2021-01-08): Mon Jan  1 00:00:00 2024\n\ncontents = \"Text Format Volume Group\"\nversion = 1\n\ndescription = \"\"\n\ncreation_host = \"test\"\ncreation_time = 1700000000\n\n{} {{\n\tid = \"{}\"\n\tseqno = 1\n\tformat = \"lvm2\"\n\tstatus = [\"RESIZEABLE\", \"READ\", \"WRITE\"]\n\tflags = []\n\textent_size = {EXT}\n\tmax_lv = 0\n\tmax_pv = 0\n\tmetadata_copies = 0\n\n\tphysical_volumes {{\n\n\t\tpv0 {{\n\t\t\tid = \"{}\"\n\t\t\tdevice = \"/dev/test\"\n\n\t\t\tstatus = [\"ALLOCATABLE\"]\n\t\t\tflags = []\n\t\t\tdev_size = {}\n\t\t\tpe_start = {PE_START}\n\t\t\tpe_count = {}\n\t\t}}\n\t}}\n\n\tlogical_volumes {{\n{}\t}}\n}}\n",
            self.vg,
            dashed(&format!("vguuid{:026}", self.id)),
            dashed(&format!("pvuuid{:026}", self.id)),
            PE_START + self.pe * EXT,
            self.pe,
            self.lvs
        )
    }

    /// The group as a fresh assembly of the image (handles of an earlier one
    /// must have been dropped to see the disk and not their memory).
    fn open(&self) -> Vg {
        let mut bytes = self.text().into_bytes();
        bytes.push(0);
        let mut h = [0u8; 512];
        h[4..20].copy_from_slice(b" LVM2 x[5A%r0N*>");
        h[20..24].copy_from_slice(&1u32.to_le_bytes());
        h[24..32].copy_from_slice(&MDA_OFF.to_le_bytes());
        h[32..40].copy_from_slice(&MDA_SIZE.to_le_bytes());
        h[40..48].copy_from_slice(&512u64.to_le_bytes());
        h[48..56].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        h[56..60].copy_from_slice(&lvm_crc(0xf597_a6cf, &bytes).to_le_bytes());
        let crc = lvm_crc(0xf597_a6cf, &h[4..]);
        h[0..4].copy_from_slice(&crc.to_le_bytes());
        self.mem.put(MDA_OFF, &h);
        self.mem.put(MDA_OFF + 512, &bytes);
        let pvs = pvs_on(&share(Box::new(self.mem.clone())), "img0");
        assemble(pvs).into_iter().find(|v| v.name() == self.vg).expect("volume group")
    }
}

fn read_all(src: &dyn DiskSource) -> Vec<u8> {
    let n = src.size().unwrap() as usize;
    let mut v = vec![0u8; n];
    rawfscore::disk::read_exact_at(src, 0, &mut v).unwrap();
    v
}

fn refused(e: &FsError, what: &str) -> bool {
    matches!(e, FsError::WriteRefused(m) if m.contains(what))
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

// ---------------------------------------------------------------------------
// Old-style snapshots

const CHUNK: usize = 4096;

/// A persistent exception store: header, metadata areas and data chunks.
fn cow_image(chunk_sectors: u64, total: usize, valid: bool, exc: &[(u64, u64)], chunks: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let chunk = (chunk_sectors * 512) as usize;
    let epa = chunk / 16;
    let mut img = vec![0u8; total];
    img[0..4].copy_from_slice(&0x7041_6e53u32.to_le_bytes());
    img[4..8].copy_from_slice(&u32::from(valid).to_le_bytes());
    img[8..12].copy_from_slice(&1u32.to_le_bytes());
    img[12..16].copy_from_slice(&(chunk_sectors as u32).to_le_bytes());
    for (i, (old, new)) in exc.iter().enumerate() {
        let at = (1 + (epa + 1) * (i / epa)) * chunk + (i % epa) * 16;
        img[at..at + 8].copy_from_slice(&old.to_le_bytes());
        img[at + 8..at + 16].copy_from_slice(&new.to_le_bytes());
    }
    for (c, d) in chunks {
        let at = *c as usize * chunk;
        img[at..at + d.len()].copy_from_slice(d);
    }
    img
}

/// The header and the exceptions of a store, read independently.
fn cow_decode(img: &[u8], chunk_sectors: u64) -> (bool, Vec<(u64, u64)>) {
    let chunk = (chunk_sectors * 512) as usize;
    let epa = chunk / 16;
    assert_eq!(le32(img, 0), 0x7041_6e53, "magic");
    assert_eq!(le32(img, 8), 1, "version");
    assert_eq!(le32(img, 12) as u64, chunk_sectors, "chunk size");
    let mut out = Vec::new();
    let mut area = 0;
    loop {
        let base = (1 + (epa + 1) * area) * chunk;
        if base + chunk > img.len() {
            break;
        }
        let mut full = true;
        for i in 0..epa {
            let (o, n) = (le64(img, base + i * 16), le64(img, base + i * 16 + 8));
            if n == 0 {
                full = false;
                break;
            }
            out.push((o, n));
        }
        if !full {
            break;
        }
        area += 1;
    }
    (le32(img, 4) != 0, out)
}

/// What `origin` looks like after the exceptions: the chunk `old` is read
/// from the chunk `new` of `cow`.
fn through(origin: &[u8], cow: &[u8], chunk: usize, exc: &[(u64, u64)]) -> Vec<u8> {
    let mut v = origin.to_vec();
    for (old, new) in exc {
        let (o, n) = (*old as usize * chunk, *new as usize * chunk);
        let len = chunk.min(v.len().saturating_sub(o));
        v[o..o + len].copy_from_slice(&cow[n..n + len]);
    }
    v
}

fn snap_body(chunk_sectors: u64, origin: &str, cow: &str, merging: bool) -> String {
    format!(
        "type = \"snapshot\"\n\t\t\t\tchunk_size = {chunk_sectors}\n\t\t\t\torigin = \"{origin}\"\n\t\t\t\t{} = \"{cow}\"",
        if merging { "merging_store" } else { "cow_store" }
    )
}

/// An origin of 16 extents with one snapshot (chunks of 4096 bytes, a store
/// of `cow_ext` extents holding `exc`), returning the image, the offsets of
/// the origin and of the store and the origin's bytes.
fn one_snapshot(name: &str, id: u32, cow_ext: u64, exc: &[(u64, u64)], valid: bool, fresh: bool) -> (Img, u64, u64, Vec<u8>) {
    let mut img = Img::new(name, id, 16 + cow_ext + 2);
    let base = img.linear("base", true, 16);
    let cow = img.linear("cow", false, cow_ext);
    img.virt("snap", true, 16, &snap_body(8, "base", "cow", false));
    let data = pattern(16 * EXT_BYTES as usize, id);
    img.mem.put(base, &data);
    if !fresh {
        let chunks: Vec<(u64, Vec<u8>)> = exc.iter().map(|(_, n)| (*n, pattern(CHUNK, 9000 + *n as u32))).collect();
        img.mem.put(cow, &cow_image(8, (cow_ext * EXT_BYTES) as usize, valid, exc, &chunks));
    }
    (img, base, cow, data)
}

#[test]
fn a_snapshot_reads_its_exceptions_and_the_origin_for_the_rest() {
    let exc = [(3u64, 2u64), (10, 3), (0, 4), (127, 5)];
    let (img, base, cow, data) = one_snapshot("vgs1", 101, 2, &exc, true, false);
    let vg = img.open();
    let infos = vg.lvs();
    let names: Vec<&str> = infos.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["base", "snap"], "the store is hidden");
    let snap_info = infos.iter().find(|i| i.name == "snap").unwrap();
    assert_eq!(snap_info.kind, "snapshot");
    assert_eq!(snap_info.size, 16 * EXT_BYTES);
    assert!(snap_info.unsupported.is_none(), "{:?}", snap_info.unsupported);
    let cow_bytes = img.mem.get(cow, (2 * EXT_BYTES) as usize);
    let expect = through(&data, &cow_bytes, CHUNK, &exc);
    let snap = vg.open_lv("snap", false).unwrap();
    assert_eq!(read_all(&snap), expect);
    // The origin is what is on the disk.
    assert_eq!(read_all(&vg.open_lv("base", false).unwrap()), data);
    // Unaligned reads across exception and origin chunks.
    let mut b = vec![0u8; 9000];
    assert_eq!(snap.read_at(3 * CHUNK as u64 - 500, &mut b).unwrap(), 9000);
    assert_eq!(b, expect[3 * CHUNK - 500..3 * CHUNK + 8500]);
    // The last chunk (127) is an exception too.
    assert_eq!(&expect[127 * CHUNK..128 * CHUNK], &cow_bytes[5 * CHUNK..6 * CHUNK]);
    let _ = base;
}

#[test]
fn writes_to_a_snapshot_make_exceptions_that_persist() {
    let (img, base, cow, data) = one_snapshot("vgs2", 102, 2, &[(1, 2)], true, false);
    let vg = img.open();
    let snap = vg.open_lv("snap", true).unwrap();
    // A write of 6000 bytes at 3000 into chunk 5 reaches chunks 5, 6 and 7 (none has an
    // exception), and a second one goes into chunk 1 (has one).
    let w = pattern(6000, 5);
    let at = 5 * CHUNK as u64 + 3000;
    assert_eq!(snap.write_at(at, &w).unwrap(), 6000);
    assert_eq!(snap.write_at(CHUNK as u64 + 10, &w[..100]).unwrap(), 100);
    let mut expect = {
        let cow_bytes = img.mem.get(cow, (2 * EXT_BYTES) as usize);
        let _ = cow_bytes;
        let mut e = data.clone();
        // chunk 1 came from the store before the writes
        e[CHUNK..2 * CHUNK].copy_from_slice(&pattern(CHUNK, 9000 + 2));
        e
    };
    expect[at as usize..at as usize + 6000].copy_from_slice(&w);
    expect[CHUNK + 10..CHUNK + 110].copy_from_slice(&w[..100]);
    assert_eq!(read_all(&snap), expect);
    // The origin is untouched on disk.
    assert_eq!(img.mem.get(base, data.len()), data);
    // The store: header, and the exceptions in the order they were made.
    let after = img.mem.get(cow, (2 * EXT_BYTES) as usize);
    let (valid, exc) = cow_decode(&after, 8);
    assert!(valid);
    assert_eq!(exc, [(1, 2), (5, 3), (6, 4), (7, 5)]);
    // Chunks 5, 6 and 7 of the store hold what the origin had, then the write.
    assert_eq!(&after[3 * CHUNK..3 * CHUNK + 3000], &data[5 * CHUNK..5 * CHUNK + 3000]);
    assert_eq!(&after[3 * CHUNK + 3000..4 * CHUNK], &w[..1096]);
    drop(snap);
    drop(vg);
    // Reopened from the disk alone, the same view.
    let vg = img.open();
    assert_eq!(read_all(&vg.open_lv("snap", false).unwrap()), expect);
}

#[test]
fn writes_to_the_origin_copy_the_old_chunks_into_every_snapshot_first() {
    let mut img = Img::new("vgs3", 103, 16 + 2 + 3 + 1);
    let base = img.linear("base", true, 16);
    let cow8 = img.linear("cow8", false, 2);
    let cow16 = img.linear("cow16", false, 3);
    img.virt("s8", true, 16, &snap_body(8, "base", "cow8", false));
    img.virt("s16", true, 16, &snap_body(16, "base", "cow16", false));
    let old = pattern(16 * EXT_BYTES as usize, 33);
    img.mem.put(base, &old);
    img.mem.put(cow8, &cow_image(8, (2 * EXT_BYTES) as usize, true, &[], &[]));
    img.mem.put(cow16, &cow_image(16, (3 * EXT_BYTES) as usize, true, &[], &[]));
    let vg = img.open();
    assert_eq!(vg.lvs().len(), 3);
    let origin = vg.open_lv("base", true).unwrap();
    let w = pattern(10_000, 8);
    origin.write_at(10_000, &w).unwrap();
    let mut new = old.clone();
    new[10_000..20_000].copy_from_slice(&w);
    assert_eq!(read_all(&origin), new);
    assert_eq!(img.mem.get(base, new.len()), new);
    // Both snapshots still show what the origin was.
    assert_eq!(read_all(&vg.open_lv("s8", false).unwrap()), old);
    assert_eq!(read_all(&vg.open_lv("s16", false).unwrap()), old);
    // Their stores: chunks 2..=4 of 4 KiB, and chunks 1..=2 of 8 KiB.
    let (v8, e8) = cow_decode(&img.mem.get(cow8, (2 * EXT_BYTES) as usize), 8);
    let (v16, e16) = cow_decode(&img.mem.get(cow16, (3 * EXT_BYTES) as usize), 16);
    assert!(v8 && v16);
    assert_eq!(e8, [(2, 2), (3, 3), (4, 4)]);
    assert_eq!(e16, [(1, 2), (2, 3)]);
    let s8 = img.mem.get(cow8, (2 * EXT_BYTES) as usize);
    assert_eq!(&s8[2 * CHUNK..3 * CHUNK], &old[2 * CHUNK..3 * CHUNK]);
    // A second write to the same chunks makes no new exception.
    origin.write_at(10_100, &w[..50]).unwrap();
    let (_, again) = cow_decode(&img.mem.get(cow8, (2 * EXT_BYTES) as usize), 8);
    assert_eq!(again.len(), 3);
    // Reopened from the disk, everything the same.
    drop(origin);
    drop(vg);
    let vg = img.open();
    assert_eq!(read_all(&vg.open_lv("s8", false).unwrap()), old);
    assert_eq!(read_all(&vg.open_lv("s16", false).unwrap()), old);
}

#[test]
fn a_full_store_refuses_the_write_before_anything_is_written() {
    // One extent is 8 chunks: header, one metadata chunk, six for data.
    let (img, base, cow, data) = one_snapshot("vgs4", 104, 1, &[], true, false);
    let vg = img.open();
    let origin = vg.open_lv("base", true).unwrap();
    let before_cow = img.mem.get(cow, EXT_BYTES as usize);
    let e = origin.try_write(0, &vec![7u8; 7 * CHUNK]).unwrap_err();
    assert!(refused(&e, "no room"), "{e}");
    assert_eq!(img.mem.get(base, data.len()), data, "the origin was not written");
    assert_eq!(img.mem.get(cow, EXT_BYTES as usize), before_cow, "the store was not written");
    // Six chunks fit.
    origin.try_write(0, &vec![7u8; 6 * CHUNK]).unwrap();
    let (_, exc) = cow_decode(&img.mem.get(cow, EXT_BYTES as usize), 8);
    assert_eq!(exc.len(), 6);
    // The seventh does not.
    let e = origin.try_write(6 * CHUNK as u64, &[1u8; 10]).unwrap_err();
    assert!(refused(&e, "no room"), "{e}");
    // The snapshot itself cannot take a write that needs a chunk either.
    let snap = vg.open_lv("snap", true).unwrap();
    assert!(refused(&snap.try_write(9 * CHUNK as u64, &[1u8; 10]).unwrap_err(), "no room"));
    // A chunk that has an exception is written.
    snap.try_write(10, &[1u8; 10]).unwrap();
}

#[test]
fn a_store_never_used_gets_its_header_and_first_area_before_the_first_exception() {
    let (img, base, cow, data) = one_snapshot("vgs5", 105, 2, &[], true, true);
    assert!(img.mem.get(cow, 64).iter().all(|b| *b == 0));
    let vg = img.open();
    let snap = vg.open_lv("snap", false).unwrap();
    assert_eq!(read_all(&snap), data, "an empty store shows the origin");
    let origin = vg.open_lv("base", true).unwrap();
    origin.write_at(CHUNK as u64 * 3 + 7, &[0xAB; 20]).unwrap();
    let store = img.mem.get(cow, (2 * EXT_BYTES) as usize);
    let (valid, exc) = cow_decode(&store, 8);
    assert!(valid);
    assert_eq!(exc, [(3, 2)]);
    assert_eq!(&store[2 * CHUNK..3 * CHUNK], &data[3 * CHUNK..4 * CHUNK]);
    assert_eq!(read_all(&snap), data);
    assert_eq!(img.mem.get(base + 3 * CHUNK as u64 + 7, 20), [0xAB; 20]);
}

#[test]
fn exceptions_continue_in_the_next_metadata_area() {
    // 256 exceptions per area; 300 chunks written.
    let mut img = Img::new("vgs6", 106, 48 + 40 + 2);
    let base = img.linear("base", true, 48);
    let cow = img.linear("cow", false, 40);
    img.virt("snap", true, 48, &snap_body(8, "base", "cow", false));
    let old = pattern(48 * EXT_BYTES as usize, 66);
    img.mem.put(base, &old);
    img.mem.put(cow, &cow_image(8, (40 * EXT_BYTES) as usize, true, &[], &[]));
    let vg = img.open();
    let origin = vg.open_lv("base", true).unwrap();
    let w = pattern(300 * CHUNK, 4);
    origin.write_at(0, &w).unwrap();
    let store = img.mem.get(cow, (40 * EXT_BYTES) as usize);
    let (_, exc) = cow_decode(&store, 8);
    assert_eq!(exc.len(), 300);
    for (i, (old_c, new_c)) in exc.iter().enumerate() {
        assert_eq!(*old_c, i as u64);
        // data chunks 2..=257, metadata of the second area at 258, then 259...
        let want = if i < 256 { 2 + i as u64 } else { 259 + (i as u64 - 256) };
        assert_eq!(*new_c, want, "exception {i}");
    }
    assert_eq!(read_all(&vg.open_lv("snap", false).unwrap()), old);
    drop(origin);
    drop(vg);
    let vg = img.open();
    assert_eq!(read_all(&vg.open_lv("snap", false).unwrap()), old);
    // A further write goes on after the 300th.
    let origin = vg.open_lv("base", true).unwrap();
    origin.write_at(300 * CHUNK as u64, &[1u8; 5]).unwrap();
    let (_, exc) = cow_decode(&img.mem.get(cow, (40 * EXT_BYTES) as usize), 8);
    assert_eq!(exc.last(), Some(&(300, 259 + 44)));
}

#[test]
fn a_snapshot_that_is_invalid_reads_as_an_error_and_is_left_alone() {
    let (img, base, cow, data) = one_snapshot("vgs7", 107, 2, &[(1, 2)], false, false);
    let vg = img.open();
    let snap = vg.open_lv("snap", false).unwrap();
    let mut b = [0u8; 16];
    assert!(snap.read_at(0, &mut b).is_err());
    assert!(refused(&vg.open_lv("snap", true).unwrap().try_write(0, &[1]).unwrap_err(), "invalid"));
    let before = img.mem.get(cow, (2 * EXT_BYTES) as usize);
    let origin = vg.open_lv("base", true).unwrap();
    origin.write_at(0, &[9u8; 100]).unwrap();
    assert_eq!(img.mem.get(cow, (2 * EXT_BYTES) as usize), before, "an invalid snapshot is skipped");
    assert_eq!(img.mem.get(base, 100), [9u8; 100]);
    assert_eq!(img.mem.get(base + 100, 100), data[100..200]);
}

#[test]
fn the_origin_of_a_merging_snapshot_reads_and_writes_through_it() {
    let exc = [(2u64, 2u64), (4, 3)];
    let mut img = Img::new("vgs8", 108, 16 + 2 + 2);
    let base = img.linear("base", true, 16);
    let cow = img.linear("cow", false, 2);
    img.virt("snap", true, 16, &snap_body(8, "base", "cow", true));
    let data = pattern(16 * EXT_BYTES as usize, 77);
    img.mem.put(base, &data);
    let chunks: Vec<(u64, Vec<u8>)> = exc.iter().map(|(_, n)| (*n, pattern(CHUNK, 500 + *n as u32))).collect();
    img.mem.put(cow, &cow_image(8, (2 * EXT_BYTES) as usize, true, &exc, &chunks));
    let vg = img.open();
    let store = img.mem.get(cow, (2 * EXT_BYTES) as usize);
    let view = through(&data, &store, CHUNK, &exc);
    let origin = vg.open_lv("base", true).unwrap();
    assert_eq!(read_all(&origin), view, "the origin reads what the merge will leave");
    assert_eq!(read_all(&vg.open_lv("snap", false).unwrap()), view);
    // A write over chunks 1..=2 goes to the origin (chunk 1) and the store (chunk 2).
    let w = pattern(2 * CHUNK, 3);
    origin.write_at(CHUNK as u64, &w).unwrap();
    assert_eq!(img.mem.get(base + CHUNK as u64, CHUNK), w[..CHUNK]);
    assert_eq!(img.mem.get(base + 2 * CHUNK as u64, CHUNK), data[2 * CHUNK..3 * CHUNK], "chunk 2 stays in the origin");
    assert_eq!(img.mem.get(cow + 2 * CHUNK as u64, CHUNK), w[CHUNK..]);
    // The merging snapshot itself is not written.
    let snap = vg.open_lv("snap", true).unwrap();
    assert!(refused(&snap.try_write(0, &[1]).unwrap_err(), "merged"));
}

// ---------------------------------------------------------------------------
// dm-cache

const MB: usize = 4096;

fn bsum(block: &mut [u8], xor: u32) {
    let c = crc32c_raw(0xFFFF_FFFF, &block[4..]) ^ xor;
    block[0..4].copy_from_slice(&c.to_le_bytes());
}

fn bnode(blocknr: u64, ents: &[(u64, u64)]) -> Vec<u8> {
    let mut b = vec![0u8; MB];
    let max = (MB - 32) / 16 / 3 * 3;
    b[4..8].copy_from_slice(&2u32.to_le_bytes());
    b[8..16].copy_from_slice(&blocknr.to_le_bytes());
    b[16..20].copy_from_slice(&(ents.len() as u32).to_le_bytes());
    b[20..24].copy_from_slice(&(max as u32).to_le_bytes());
    b[24..28].copy_from_slice(&8u32.to_le_bytes());
    for (i, (k, v)) in ents.iter().enumerate() {
        b[32 + i * 8..40 + i * 8].copy_from_slice(&k.to_le_bytes());
        b[32 + max * 8 + i * 8..40 + max * 8 + i * 8].copy_from_slice(&v.to_le_bytes());
    }
    bsum(&mut b, 121_107);
    b
}

fn ablock(blocknr: u64, values: &[u64]) -> Vec<u8> {
    let mut b = vec![0u8; MB];
    b[4..8].copy_from_slice(&509u32.to_le_bytes());
    b[8..12].copy_from_slice(&(values.len() as u32).to_le_bytes());
    b[12..16].copy_from_slice(&8u32.to_le_bytes());
    b[16..24].copy_from_slice(&blocknr.to_le_bytes());
    for (i, v) in values.iter().enumerate() {
        b[24 + i * 8..32 + i * 8].copy_from_slice(&v.to_le_bytes());
    }
    bsum(&mut b, 595_846_735);
    b
}

/// The metadata of a cache: `maps[i]` is the (origin block, dirty) held by
/// cache block `i`, if any. Blocks: 0 superblock, 1 btree and 2 array of the
/// mappings, 3 btree and 4 array of the dirty bitset (version 2).
fn cmeta(version: u32, clean: bool, needs_check: bool, block_sectors: u32, maps: &[Option<(u64, bool)>]) -> Vec<u8> {
    let mut m = vec![0u8; 8 * MB];
    let vals: Vec<u64> = maps
        .iter()
        .map(|e| match e {
            Some((o, d)) => (o << 16) | 1 | if version == 1 && *d { 2 } else { 0 },
            None => 0,
        })
        .collect();
    m[MB..2 * MB].copy_from_slice(&bnode(1, &[(0, 2)]));
    m[2 * MB..3 * MB].copy_from_slice(&ablock(2, &vals));
    let mut words = vec![0u64; maps.len().div_ceil(64).max(1)];
    for (i, e) in maps.iter().enumerate() {
        if matches!(e, Some((_, true))) {
            words[i / 64] |= 1 << (i % 64);
        }
    }
    m[3 * MB..4 * MB].copy_from_slice(&bnode(3, &[(0, 4)]));
    m[4 * MB..5 * MB].copy_from_slice(&ablock(4, &words));
    let mut sb = vec![0u8; MB];
    let flags = u32::from(clean) | if needs_check { 2 } else { 0 };
    sb[4..8].copy_from_slice(&flags.to_le_bytes());
    sb[32..40].copy_from_slice(&0o6142003u64.to_le_bytes());
    sb[40..44].copy_from_slice(&version.to_le_bytes());
    sb[44..47].copy_from_slice(b"smq");
    sb[60..64].copy_from_slice(&4u32.to_le_bytes());
    sb[192..200].copy_from_slice(&1u64.to_le_bytes());
    sb[232..236].copy_from_slice(&block_sectors.to_le_bytes());
    sb[236..240].copy_from_slice(&8u32.to_le_bytes());
    sb[240..244].copy_from_slice(&(maps.len() as u32).to_le_bytes());
    sb[284..292].copy_from_slice(&3u64.to_le_bytes());
    bsum(&mut sb, 9_031_977);
    m[..MB].copy_from_slice(&sb);
    m
}

/// A cache of 4 blocks of one extent (64 sectors) over an origin of 8
/// extents: returns the image, the offsets of origin, data and metadata, and
/// the contents of origin and cache data.
struct CacheCase {
    img: Img,
    origin: u64,
    cdata: u64,
    cmeta: u64,
    o: Vec<u8>,
    c: Vec<u8>,
}

fn cache_case(name: &str, id: u32, meta: &[u8]) -> CacheCase {
    let mut img = Img::new(name, id, 8 + 4 + 1 + 1);
    let origin = img.linear("corig", false, 8);
    let cdata = img.linear("cdata", false, 4);
    let cm = img.linear("cmeta", false, 1);
    img.virt(
        "cpool",
        false,
        4,
        "type = \"cache-pool\"\n\t\t\t\tdata = \"cdata\"\n\t\t\t\tmetadata = \"cmeta\"\n\t\t\t\tchunk_size = 64\n\t\t\t\tcache_mode = \"writeback\"\n\t\t\t\tpolicy = \"smq\"",
    );
    img.virt("lv", true, 8, "type = \"cache\"\n\t\t\t\tcache_pool = \"cpool\"\n\t\t\t\torigin = \"corig\"");
    let o = pattern(8 * EXT_BYTES as usize, id);
    let c = pattern(4 * EXT_BYTES as usize, id + 1);
    img.mem.put(origin, &o);
    img.mem.put(cdata, &c);
    img.mem.put(cm, meta);
    CacheCase { img, origin, cdata, cmeta: cm, o, c }
}

const BLK: usize = EXT_BYTES as usize;

#[test]
fn a_cache_reads_dirty_and_clean_blocks_from_the_cache_and_the_rest_from_the_origin() {
    // cache block 0 holds origin block 2 (dirty), 1 holds 5 (clean), 2 is
    // free, 3 holds 7 (dirty).
    let maps = [Some((2, true)), Some((5, false)), None, Some((7, true))];
    let k = cache_case("vgc1", 201, &cmeta(1, true, false, 64, &maps));
    // A clean block holds what the origin holds.
    k.img.mem.put(k.cdata + EXT_BYTES, &k.o[5 * BLK..6 * BLK]);
    let vg = k.img.open();
    let infos = vg.lvs();
    assert_eq!(infos.len(), 1, "the pool and its parts are hidden");
    assert_eq!(infos[0].kind, "cache");
    assert!(infos[0].unsupported.is_none(), "{:?}", infos[0].unsupported);
    let lv = vg.open_lv("lv", false).unwrap();
    let mut expect = k.o.clone();
    expect[2 * BLK..3 * BLK].copy_from_slice(&k.c[..BLK]);
    expect[7 * BLK..8 * BLK].copy_from_slice(&k.c[3 * BLK..4 * BLK]);
    assert_eq!(read_all(&lv), expect);
    // An unclean shutdown makes every valid block dirty: the cache wins for 5 too.
    let k2 = cache_case("vgc1b", 202, &cmeta(1, false, false, 64, &maps));
    let vg2 = k2.img.open();
    let mut e2 = k2.o.clone();
    for (cb, ob) in [(0usize, 2usize), (1, 5), (3, 7)] {
        e2[ob * BLK..(ob + 1) * BLK].copy_from_slice(&k2.c[cb * BLK..(cb + 1) * BLK]);
    }
    assert_eq!(read_all(&vg2.open_lv("lv", false).unwrap()), e2);
}

#[test]
fn the_dirty_bitset_of_version_two_says_what_is_dirty() {
    let maps = [Some((1, false)), Some((6, true)), None, None];
    let k = cache_case("vgc2", 203, &cmeta(2, true, false, 64, &maps));
    k.img.mem.put(k.cdata, &k.o[BLK..2 * BLK]);
    let vg = k.img.open();
    let lv = vg.open_lv("lv", true).unwrap();
    let mut expect = k.o.clone();
    expect[6 * BLK..7 * BLK].copy_from_slice(&k.c[BLK..2 * BLK]);
    assert_eq!(read_all(&lv), expect);
    // Writing block 6 (dirty) changes the cache only.
    let w = pattern(300, 1);
    lv.write_at(6 * EXT_BYTES + 100, &w).unwrap();
    assert_eq!(k.img.mem.get(k.cdata + EXT_BYTES + 100, 300), w);
    assert_eq!(k.img.mem.get(k.origin + 6 * EXT_BYTES, BLK), k.o[6 * BLK..7 * BLK]);
    expect[6 * BLK + 100..6 * BLK + 400].copy_from_slice(&w);
    assert_eq!(read_all(&lv), expect);
}

#[test]
fn writes_go_where_the_mapping_keeps_them_consistent() {
    let maps = [Some((2, true)), Some((5, false)), None, None];
    let k = cache_case("vgc3", 204, &cmeta(1, true, false, 64, &maps));
    k.img.mem.put(k.cdata + EXT_BYTES, &k.o[5 * BLK..6 * BLK]);
    let before_meta = k.img.mem.get(k.cmeta, 8 * MB);
    let vg = k.img.open();
    let lv = vg.open_lv("lv", true).unwrap();
    // One write over blocks 4 (unmapped), 5 (clean) and 6 (unmapped).
    let at = 5 * EXT_BYTES - 700;
    let w = pattern(EXT_BYTES as usize + 1400, 6);
    lv.write_at(at, &w).unwrap();
    let mut o = k.o.clone();
    o[at as usize..at as usize + w.len()].copy_from_slice(&w);
    assert_eq!(k.img.mem.get(k.origin, o.len()), o, "the origin has all of it");
    assert_eq!(k.img.mem.get(k.cdata + EXT_BYTES, BLK), o[5 * BLK..6 * BLK], "the clean cache block too");
    assert_eq!(k.img.mem.get(k.cdata, BLK), k.c[..BLK], "the dirty block is not touched");
    assert_eq!(k.img.mem.get(k.cmeta, 8 * MB), before_meta, "the metadata is never written");
    // The dirty block: the cache alone.
    lv.write_at(2 * EXT_BYTES, &[0xEE; 64]).unwrap();
    assert_eq!(k.img.mem.get(k.cdata, 64), [0xEE; 64]);
    assert_eq!(k.img.mem.get(k.origin + 2 * EXT_BYTES, 64), o[2 * BLK..2 * BLK + 64]);
    let mut seen = vec![0u8; 64];
    lv.read_at(2 * EXT_BYTES, &mut seen).unwrap();
    assert_eq!(seen, [0xEE; 64]);
}

#[test]
fn a_cache_that_asks_for_a_check_is_not_written_where_it_holds_blocks() {
    let maps = [Some((2, true)), None, None, None];
    let k = cache_case("vgc4", 205, &cmeta(1, true, true, 64, &maps));
    let vg = k.img.open();
    let lv = vg.open_lv("lv", true).unwrap();
    let e = lv.try_write(2 * EXT_BYTES, &[1]).unwrap_err();
    assert!(refused(&e, "not trusted"), "{e}");
    lv.try_write(4 * EXT_BYTES, &[1]).unwrap();
    assert_eq!(k.img.mem.get(k.origin + 4 * EXT_BYTES, 1), [1]);
    // A damaged superblock gives errors, not panics.
    let mut bad = cmeta(1, true, false, 64, &maps);
    bad[100] ^= 1;
    let k = cache_case("vgc4b", 206, &bad);
    let vg = k.img.open();
    let mut b = [0u8; 8];
    assert!(vg.open_lv("lv", false).unwrap().read_at(0, &mut b).is_err());
}

#[test]
fn a_cachevol_is_split_into_metadata_and_data() {
    let maps = [Some((3, true)), None, None, None];
    let meta = cmeta(2, true, false, 64, &maps);
    let mut img = Img::new("vgc5", 207, 8 + 5);
    let origin = img.linear("corig", false, 8);
    let cvol = img.linear("cvol", false, 5);
    img.virt(
        "lv",
        true,
        8,
        "type = \"cache\"\n\t\t\t\tcache_pool = \"cvol\"\n\t\t\t\torigin = \"corig\"\n\t\t\t\tmetadata_format = 2\n\t\t\t\tmetadata_start = 0\n\t\t\t\tmetadata_len = 64\n\t\t\t\tdata_start = 64\n\t\t\t\tdata_len = 256",
    );
    let o = pattern(8 * BLK, 7);
    let c = pattern(4 * BLK, 8);
    img.mem.put(origin, &o);
    img.mem.put(cvol, &meta);
    img.mem.put(cvol + EXT_BYTES, &c);
    let vg = img.open();
    let mut expect = o.clone();
    expect[3 * BLK..4 * BLK].copy_from_slice(&c[..BLK]);
    assert_eq!(read_all(&vg.open_lv("lv", false).unwrap()), expect);
}

// ---------------------------------------------------------------------------
// dm-writecache

const WBS: usize = 4096;

/// The fast volume: superblock, `n` entries (sector, seq) and the blocks.
fn wc_image(seq: u64, n: usize, entries: &[(usize, u64, u64)], blocks: &[(usize, Vec<u8>)]) -> Vec<u8> {
    let data_off = (64 + n * 16).div_ceil(WBS) * WBS;
    let mut v = vec![0u8; 2 * EXT_BYTES as usize];
    v[0..4].copy_from_slice(&0x2348_9321u32.to_le_bytes());
    v[4..8].copy_from_slice(&1u32.to_le_bytes());
    v[8..12].copy_from_slice(&(WBS as u32).to_le_bytes());
    v[16..24].copy_from_slice(&(n as u64).to_le_bytes());
    v[24..32].copy_from_slice(&seq.to_le_bytes());
    for i in 0..n {
        v[64 + i * 16..72 + i * 16].copy_from_slice(&u64::MAX.to_le_bytes());
        v[72 + i * 16..80 + i * 16].copy_from_slice(&u64::MAX.to_le_bytes());
    }
    for &(i, sector, s) in entries {
        v[64 + i * 16..72 + i * 16].copy_from_slice(&sector.to_le_bytes());
        v[72 + i * 16..80 + i * 16].copy_from_slice(&s.to_le_bytes());
    }
    for (i, d) in blocks {
        v[data_off + i * WBS..data_off + (i + 1) * WBS].copy_from_slice(d);
    }
    v
}

fn wc_case(name: &str, id: u32, fast: &[u8]) -> (Img, u64, u64, Vec<u8>) {
    let mut img = Img::new(name, id, 8 + 2 + 1);
    let origin = img.linear("worig", false, 8);
    let cache = img.linear("wfast", false, 2);
    img.virt(
        "lv",
        true,
        8,
        "type = \"writecache\"\n\t\t\t\twritecache = \"wfast\"\n\t\t\t\torigin = \"worig\"\n\t\t\t\twritecache_block_size = 4096",
    );
    let o = pattern(8 * BLK, id);
    img.mem.put(origin, &o);
    img.mem.put(cache, fast);
    (img, origin, cache, o)
}

#[test]
fn a_writecache_reads_committed_entries_from_the_cache() {
    // Sector of block b of 4 KiB is b * 8. Entry 0: block 3 (seq 4, old) and
    // entry 5: block 3 (seq 6, wins); entry 1: block 9 not committed (seq 10).
    let d = |s: u32| pattern(WBS, s);
    let fast = wc_image(
        10,
        8,
        &[(0, 24, 4), (5, 24, 6), (1, 72, 10), (2, 40, 2)],
        &[(0, d(1)), (5, d(2)), (1, d(3)), (2, d(4))],
    );
    let (img, _origin, _cache, o) = wc_case("vgw1", 301, &fast);
    let vg = img.open();
    let infos = vg.lvs();
    assert_eq!(infos.iter().find(|i| i.name == "lv").map(|i| i.kind.as_str()), Some("writecache"));
    let lv = vg.open_lv("lv", false).unwrap();
    let mut expect = o.clone();
    expect[3 * WBS..4 * WBS].copy_from_slice(&d(2));
    expect[5 * WBS..6 * WBS].copy_from_slice(&d(4));
    assert_eq!(read_all(&lv), expect);
}

#[test]
fn a_write_to_a_cached_block_writes_it_back_and_frees_every_entry_of_it() {
    let d = |s: u32| pattern(WBS, s);
    let fast = wc_image(10, 8, &[(0, 24, 4), (5, 24, 6), (2, 40, 2)], &[(0, d(1)), (5, d(2)), (2, d(4))]);
    let (img, origin, cache, o) = wc_case("vgw2", 302, &fast);
    let vg = img.open();
    let lv = vg.open_lv("lv", true).unwrap();
    // 100 bytes in block 3 and a whole write of block 6 (no entry).
    let w = pattern(100, 5);
    lv.write_at(3 * WBS as u64 + 200, &w).unwrap();
    lv.write_at(6 * WBS as u64, &pattern(WBS, 6)).unwrap();
    let mut expect = o.clone();
    expect[3 * WBS..4 * WBS].copy_from_slice(&d(2));
    expect[3 * WBS + 200..3 * WBS + 300].copy_from_slice(&w);
    expect[6 * WBS..7 * WBS].copy_from_slice(&pattern(WBS, 6));
    expect[5 * WBS..6 * WBS].copy_from_slice(&d(4));
    assert_eq!(read_all(&lv), expect);
    // The origin has the merged block, and both entries of block 3 are free
    // (sequence all ones), the unrelated one is not.
    assert_eq!(img.mem.get(origin + 3 * WBS as u64, WBS), expect[3 * WBS..4 * WBS]);
    let f = img.mem.get(cache, 200);
    assert_eq!(le64(&f, 72), u64::MAX);
    assert_eq!(le64(&f, 72 + 5 * 16), u64::MAX);
    assert_eq!(le64(&f, 72 + 2 * 16), 2);
    assert_eq!(le64(&f, 24), 10, "the superblock is not touched");
    drop(lv);
    drop(vg);
    // From the disk alone: the same.
    let vg = img.open();
    assert_eq!(read_all(&vg.open_lv("lv", false).unwrap()), expect);
}

#[test]
fn a_writecache_never_activated_is_the_origin() {
    let (img, origin, _cache, o) = wc_case("vgw3", 303, &vec![0u8; 2 * BLK]);
    let vg = img.open();
    let lv = vg.open_lv("lv", true).unwrap();
    assert_eq!(read_all(&lv), o);
    lv.write_at(5, &[3u8; 9]).unwrap();
    assert_eq!(img.mem.get(origin + 5, 9), [3u8; 9]);
}

// ---------------------------------------------------------------------------
// dm-integrity

#[derive(Clone, Copy, PartialEq)]
enum H {
    Crc32c,
    Sha256,
}

/// A dm-integrity device laid out from the format: 512-byte blocks.
struct Fmt {
    hash: H,
    tag: usize,
    l2i: u32,
    sections: u32,
    flags: u32,
    provided: u64,
    meta_dev: bool,
}

impl Fmt {
    fn entry_size(&self) -> usize {
        (8 + 8 + self.tag).div_ceil(8) * 8
    }
    fn section_entries(&self) -> usize {
        504 / self.entry_size() * 8
    }
    fn section_sectors(&self) -> usize {
        self.section_entries() + 8
    }
    fn initial(&self) -> usize {
        8 + self.section_sectors() * self.sections as usize
    }
    fn run(&self) -> usize {
        let pad = if self.flags & 8 != 0 { 4096 } else { 131072 };
        (self.tag << self.l2i).div_ceil(pad) * pad / 512
    }
    /// Byte offset of data sector `s` on the data volume.
    fn data_at(&self, s: u64) -> usize {
        if self.meta_dev {
            return s as usize * 512;
        }
        let (area, off) = ((s >> self.l2i) as usize, (s & ((1 << self.l2i) - 1)) as usize);
        ((area << self.l2i) + (area + 1) * self.run() + self.initial() + off) * 512
    }
    /// Byte offset of the tag of sector `s` on the metadata volume.
    fn tag_at(&self, s: u64) -> usize {
        if self.meta_dev {
            return self.initial() * 512 + s as usize * self.tag;
        }
        let (area, off) = ((s >> self.l2i) as usize, (s & ((1 << self.l2i) - 1)) as usize);
        (self.initial() + (area << self.l2i) + area * self.run()) * 512 + off * self.tag
    }
    fn tag_of(&self, s: u64, data: &[u8]) -> Vec<u8> {
        let mut input = s.to_le_bytes().to_vec();
        input.extend_from_slice(data);
        let mut t = match self.hash {
            H::Crc32c => (!crc32c_raw(0xFFFF_FFFF, &input)).to_le_bytes().to_vec(),
            H::Sha256 => Sha256::digest(&input).to_vec(),
        };
        t.resize(self.tag, 0);
        t
    }
    fn entry_off(&self, n: usize) -> usize {
        (n % 8) * 512 + (n / 8) * self.entry_size()
    }
    /// A pristine journal: every sector with the first commit id, no entry used.
    fn pristine(&self) -> Vec<u8> {
        let mut j = vec![0u8; self.section_sectors() * 512 * self.sections as usize];
        for i in 0..self.sections as usize {
            let base = i * self.section_sectors() * 512;
            for n in 0..self.section_entries() {
                let o = base + self.entry_off(n) + 4;
                j[o..o + 4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
            }
            for s in 0..self.section_sectors() {
                let id = 0x1111_1111_1111_1111u64 ^ (((i as u64) << 32) ^ s as u64);
                j[base + s * 512 + 504..base + s * 512 + 512].copy_from_slice(&id.to_le_bytes());
            }
        }
        j
    }
    fn superblock(&self) -> Vec<u8> {
        let mut sb = vec![0u8; 512];
        sb[..8].copy_from_slice(b"integrt\0");
        sb[8] = if self.meta_dev { 2 } else { 4 };
        sb[9] = self.l2i as u8;
        sb[10..12].copy_from_slice(&(self.tag as u16).to_le_bytes());
        sb[12..16].copy_from_slice(&self.sections.to_le_bytes());
        sb[16..24].copy_from_slice(&self.provided.to_le_bytes());
        sb[24..28].copy_from_slice(&self.flags.to_le_bytes());
        sb
    }
    /// Sectors a data volume needs.
    fn data_sectors(&self) -> usize {
        if self.meta_dev {
            self.provided as usize
        } else {
            self.data_at(self.provided - 1) / 512 + 1
        }
    }
    /// Writes the superblock, the journal, the blocks of `plain` and their
    /// tags through `data` and `meta` (the same place without a metadata
    /// volume).
    fn format(&self, plain: &[u8], data: &dyn Fn(u64, &[u8]), meta: &dyn Fn(u64, &[u8])) {
        meta(0, &self.superblock());
        meta(4096, &self.pristine());
        for s in 0..self.provided {
            let d = &plain[s as usize * 512..(s as usize + 1) * 512];
            data(self.data_at(s) as u64, d);
            meta(self.tag_at(s) as u64, &self.tag_of(s, d));
        }
    }
}

struct IntCase {
    img: Img,
    fmt: Fmt,
    plain: Vec<u8>,
    data: u64,
    meta: u64,
}

const INT_SECTORS: u64 = 2048;

fn integ_text(mode: &str, hash: &str, tag: usize, meta: bool, extra: &str) -> String {
    format!(
        "type = \"integrity\"\n\t\t\t\torigin = \"rimage\"\n\t\t\t\tdata_sectors = {INT_SECTORS}\n\t\t\t\tmode = \"{mode}\"\n\t\t\t\ttag_size = {tag}\n\t\t\t\tblock_size = 512\n\t\t\t\tinternal_hash = \"{hash}\"{}{extra}",
        if meta { "\n\t\t\t\tmeta_dev = \"imeta\"" } else { "" }
    )
}

fn int_case(name: &str, id: u32, fmt: Fmt, mode: &str, extra: &str) -> IntCase {
    let hash = if fmt.hash == H::Crc32c { "crc32c" } else { "sha256" };
    let dev_extents = (fmt.data_sectors() as u64).div_ceil(EXT) + 1;
    let meta_extents = if fmt.meta_dev { (fmt.initial() as u64 * 512 + INT_SECTORS * fmt.tag as u64).div_ceil(EXT_BYTES) + 1 } else { 0 };
    let mut img = Img::new(name, id, dev_extents + meta_extents + 2);
    let data = img.linear("rimage", false, dev_extents);
    let meta = if fmt.meta_dev { img.linear("imeta", false, meta_extents) } else { data };
    img.virt("lv", true, INT_SECTORS / EXT, &integ_text(mode, hash, fmt.tag, fmt.meta_dev, extra));
    let plain = pattern(INT_SECTORS as usize * 512, id);
    let mem = img.mem.clone();
    fmt.format(&plain, &|at, d| mem.put(data + at, d), &|at, d| mem.put(meta + at, d));
    IntCase { img, fmt, plain, data, meta }
}

fn std_fmt(hash: H, tag: usize, flags: u32) -> Fmt {
    Fmt { hash, tag, l2i: 10, sections: 2, flags, provided: INT_SECTORS, meta_dev: false }
}

impl IntCase {
    fn data_img(&self, s: u64) -> u64 {
        self.data + self.fmt.data_at(s) as u64
    }
    fn tag_img(&self, s: u64) -> u64 {
        self.meta + self.fmt.tag_at(s) as u64
    }
    fn journal(&self) -> Vec<u8> {
        self.img.mem.get(self.meta + 4096, self.fmt.pristine().len())
    }
}

#[test]
fn an_integrity_volume_reads_and_checks_every_block() {
    for (hash, tag) in [(H::Crc32c, 4usize), (H::Sha256, 32)] {
        let k = int_case("vgi1", 401, std_fmt(hash, tag, 8), "J", "");
        let vg = k.img.open();
        let infos = vg.lvs();
        assert_eq!(infos.len(), 1, "{infos:?}");
        assert_eq!(infos[0].kind, "integrity");
        assert_eq!(infos[0].size, INT_SECTORS * 512);
        assert!(infos[0].unsupported.is_none(), "{:?}", infos[0].unsupported);
        let lv = vg.open_lv("lv", false).unwrap();
        assert_eq!(read_all(&lv), k.plain);
        // The second area (sector 1024 on) is reached through its own tags.
        let mut b = vec![0u8; 1000];
        assert_eq!(lv.read_at(1024 * 512 - 500, &mut b).unwrap(), 1000);
        assert_eq!(b, k.plain[1024 * 512 - 500..1024 * 512 + 500]);
        drop(lv);
        // A flipped data bit is an error for its block and its block only.
        k.img.mem.put(k.data_img(7), &[k.plain[7 * 512] ^ 1]);
        let lv = vg.open_lv("lv", false).unwrap();
        let mut one = [0u8; 512];
        let e = lv.read_at(7 * 512, &mut one).unwrap_err();
        assert!(e.to_string().contains("checksum"), "{e}");
        assert_eq!(lv.read_at(8 * 512, &mut one).unwrap(), 512);
        // A flipped tag too.
        k.img.mem.put(k.data_img(7), &[k.plain[7 * 512]]);
        assert_eq!(lv.read_at(7 * 512, &mut one).unwrap(), 512);
        let t = k.img.mem.get(k.tag_img(1500), 1);
        k.img.mem.put(k.tag_img(1500), &[t[0] ^ 0x80]);
        assert!(lv.read_at(1500 * 512, &mut one).is_err());
    }
}

#[test]
fn integrity_writes_update_data_and_tags_through_the_journal() {
    let k = int_case("vgi2", 402, std_fmt(H::Crc32c, 4, 8), "J", "");
    let vg = k.img.open();
    let lv = vg.open_lv("lv", true).unwrap();
    // Not aligned to blocks, across the two areas.
    let at = 1024 * 512 - 700;
    let w = pattern(2000, 12);
    assert_eq!(lv.write_at(at as u64, &w).unwrap(), 2000);
    let mut expect = k.plain.clone();
    expect[at..at + 2000].copy_from_slice(&w);
    assert_eq!(read_all(&lv), expect);
    for s in 0..INT_SECTORS {
        let d = k.img.mem.get(k.data_img(s), 512);
        assert_eq!(d, expect[s as usize * 512..(s as usize + 1) * 512], "data of sector {s}");
        assert_eq!(k.img.mem.get(k.tag_img(s), 4), k.fmt.tag_of(s, &d), "tag of sector {s}");
    }
    assert_eq!(k.journal(), k.fmt.pristine(), "the journal is back to a clean one");
    assert_eq!(k.img.mem.get(k.meta + 8, 8), k.fmt.superblock()[8..16], "the superblock is as it was");
    // A write past the end is an error and changes nothing.
    assert!(lv.write_at(INT_SECTORS * 512 - 10, &[0u8; 20]).is_err());
}

#[test]
fn a_transaction_the_journal_still_holds_is_read_and_then_applied() {
    let k = int_case("vgi3", 403, std_fmt(H::Crc32c, 4, 8), "J", "");
    // A crash after the journal was written, before data and tags moved:
    // section 0 carries sequence 1 and two entries (sectors 40 and 41).
    let new40 = pattern(512, 40);
    let new41 = pattern(512, 41);
    let mut j = k.fmt.pristine();
    let sb = k.fmt.section_sectors() * 512;
    for (n, (s, d)) in [(40u64, &new40), (41, &new41)].iter().enumerate() {
        let o = k.fmt.entry_off(n);
        j[o..o + 8].copy_from_slice(&s.to_le_bytes());
        let at = (8 + n) * 512;
        j[at..at + 504].copy_from_slice(&d[..504]);
        j[o + 8..o + 16].copy_from_slice(&d[504..]);
        let t = k.fmt.tag_of(*s, d);
        j[o + 16..o + 16 + 4].copy_from_slice(&t);
    }
    for s in 0..k.fmt.section_sectors() {
        let id = 0x2222_2222_2222_2222u64 ^ s as u64;
        j[s * 512 + 504..s * 512 + 512].copy_from_slice(&id.to_le_bytes());
    }
    let _ = sb;
    k.img.mem.put(k.meta + 4096, &j);
    let vg = k.img.open();
    let lv = vg.open_lv("lv", true).unwrap();
    let mut expect = k.plain.clone();
    expect[40 * 512..41 * 512].copy_from_slice(&new40);
    expect[41 * 512..42 * 512].copy_from_slice(&new41);
    assert_eq!(read_all(&lv), expect, "the journal is part of the volume");
    // The first write applies it and resets the journal.
    lv.write_at(100 * 512, &[5u8; 512]).unwrap();
    expect[100 * 512..101 * 512].copy_from_slice(&[5u8; 512]);
    assert_eq!(read_all(&lv), expect);
    assert_eq!(k.img.mem.get(k.data_img(40), 512), new40);
    assert_eq!(k.img.mem.get(k.tag_img(41), 4), k.fmt.tag_of(41, &new41));
    assert_eq!(k.journal(), k.fmt.pristine());
}

#[test]
fn integrity_with_a_metadata_volume_keeps_the_tags_apart() {
    let fmt = Fmt { hash: H::Crc32c, tag: 4, l2i: 0, sections: 2, flags: 0, provided: INT_SECTORS, meta_dev: true };
    let k = int_case("vgi4", 404, fmt, "D", "");
    let vg = k.img.open();
    let lv = vg.open_lv("lv", true).unwrap();
    assert_eq!(read_all(&lv), k.plain);
    let w = pattern(1500, 3);
    lv.write_at(333, &w).unwrap();
    let mut expect = k.plain.clone();
    expect[333..1833].copy_from_slice(&w);
    assert_eq!(read_all(&lv), expect);
    for s in 0..4u64 {
        let d = k.img.mem.get(k.data + s * 512, 512);
        assert_eq!(d, expect[s as usize * 512..(s as usize + 1) * 512]);
        assert_eq!(k.img.mem.get(k.tag_img(s), 4), k.fmt.tag_of(s, &d));
    }
    assert_eq!(k.journal(), k.fmt.pristine());
    // A flipped tag byte is caught.
    let t = k.img.mem.get(k.tag_img(2), 1);
    k.img.mem.put(k.tag_img(2), &[t[0] ^ 1]);
    let mut b = [0u8; 512];
    assert!(lv.read_at(2 * 512, &mut b).is_err());
}

#[test]
fn a_device_that_was_not_closed_in_bitmap_mode_gets_its_dirty_regions_tagged_again() {
    // Bitmap bit 0 covers 2^15 sectors with the default setting: the whole
    // device. Data was changed behind the tags.
    let flags = 8 | 4;
    let mut fmt = std_fmt(H::Crc32c, 4, flags);
    fmt.l2i = 10;
    let k = int_case("vgi5", 405, fmt, "B", "");
    // The kernel's own bitmap size: bits cover 2^15 sectors, one bit, set.
    let mut sb = k.fmt.superblock();
    sb[29] = 15;
    k.img.mem.put(k.meta, &sb);
    let mut j = vec![0u8; k.fmt.pristine().len()];
    j[0] = 1;
    k.img.mem.put(k.meta + 4096, &j);
    let stale = pattern(512, 99);
    k.img.mem.put(k.data_img(9), &stale);
    let vg = k.img.open();
    let lv = vg.open_lv("lv", true).unwrap();
    // Until the first write the dirty region is not checked.
    let mut b = [0u8; 512];
    assert_eq!(lv.read_at(9 * 512, &mut b).unwrap(), 512);
    assert_eq!(b.to_vec(), stale);
    lv.write_at(20 * 512, &[1u8; 512]).unwrap();
    // The tags of all blocks agree with the data, the flag is clear, the
    // journal is clean.
    for s in [0u64, 9, 20, 1500, 2047] {
        let d = k.img.mem.get(k.data_img(s), 512);
        assert_eq!(k.img.mem.get(k.tag_img(s), 4), k.fmt.tag_of(s, &d), "tag of {s}");
    }
    assert_eq!(le32(&k.img.mem.get(k.meta, 512), 24) & 4, 0, "the dirty flag is cleared");
    assert_eq!(k.journal(), k.fmt.pristine());
    assert_eq!(lv.read_at(9 * 512, &mut b).unwrap(), 512);
    assert_eq!(b.to_vec(), stale);
}

#[test]
fn recovery_mode_reads_without_checking_and_is_not_written() {
    let k = int_case("vgi6", 406, std_fmt(H::Crc32c, 4, 8), "R", "");
    k.img.mem.put(k.data_img(3), &[k.plain[3 * 512] ^ 0xFF]);
    let vg = k.img.open();
    let lv = vg.open_lv("lv", true).unwrap();
    let mut b = [0u8; 512];
    assert_eq!(lv.read_at(3 * 512, &mut b).unwrap(), 512);
    assert_eq!(b[0], k.plain[3 * 512] ^ 0xFF);
    let e = lv.try_write(0, &[1]).unwrap_err();
    assert!(refused(&e, "recovery"), "{e}");
}

#[test]
fn a_recalculation_that_has_not_reached_a_sector_does_not_check_it() {
    let mut sb_flags = std_fmt(H::Crc32c, 4, 8 | 2);
    sb_flags.provided = INT_SECTORS;
    let k = int_case("vgi7", 407, sb_flags, "J", "");
    let mut sb = k.fmt.superblock();
    sb[32..40].copy_from_slice(&1000u64.to_le_bytes());
    k.img.mem.put(k.meta, &sb);
    // Past the recalculation point the tag is wrong and nobody minds.
    k.img.mem.put(k.tag_img(1500), &[0, 0, 0, 0]);
    let vg = k.img.open();
    let lv = vg.open_lv("lv", true).unwrap();
    let mut b = [0u8; 512];
    assert_eq!(lv.read_at(1500 * 512, &mut b).unwrap(), 512);
    // Before it, it is checked.
    k.img.mem.put(k.tag_img(500), &[0, 0, 0, 0]);
    assert!(lv.read_at(500 * 512, &mut b).is_err());
    lv.write_at(1500 * 512, &[2u8; 512]).unwrap();
}

#[test]
fn integrity_that_cannot_be_kept_consistent_or_checked_is_refused() {
    // Inline mode, a journal MAC, an unknown hash and a never activated device.
    let mk = |name: &str, id: u32, flags: u32, hash: &str, zero: bool| {
        let k = int_case(name, id, std_fmt(H::Crc32c, 4, flags), "J", "");
        if zero {
            k.img.mem.put(k.meta, &[0u8; 512]);
        }
        let mut k = k;
        if hash != "crc32c" {
            k.img.lvs = k.img.lvs.replace("internal_hash = \"crc32c\"", &format!("internal_hash = \"{hash}\""));
        }
        k
    };
    for (name, id, flags, hash, zero, why) in [
        ("vgi8", 408u32, 8 | 0x20, "crc32c", false, "inline"),
        ("vgi9", 409, 8 | 1, "crc32c", false, "MAC"),
        ("vgia", 410, 8, "hmac(sha256)", false, "internal hash"),
        ("vgib", 411, 8, "crc32c", true, "never written"),
    ] {
        let k = mk(name, id, flags, hash, zero);
        let vg = k.img.open();
        let e = vg.open_lv("lv", false).err().unwrap_or_else(|| panic!("{why}: opened"));
        assert!(matches!(e, FsError::Unsupported(ref m) if m.contains(why)), "{why}: {e}");
    }
}

// ---------------------------------------------------------------------------
// Images made by real LVM2 and the kernel (fixtures/lvm_cow, when present)

fn scratch(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("rawfs-lvmcow-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    p
}

#[test]
fn images_made_by_lvm2_with_snapshots_caches_and_integrity_read_as_the_kernel_reads_them() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/lvm_cow");
    let Ok(expect) = std::fs::read_to_string(dir.join("EXPECT")) else {
        crate::strict::missing("fixtures/lvm_cow");
        return;
    };
    // EXPECT: case vg lv size sha256 (one line per logical volume);
    // <case>.pv<N>.img.gz are the physical volumes of the case.
    let mut cases: Vec<String> = expect.lines().filter_map(|l| l.split(' ').next().map(str::to_string)).collect();
    cases.dedup();
    let mut checked = 0;
    for case in cases {
        let tmp = scratch(&case);
        std::fs::create_dir_all(&tmp).unwrap();
        let mut pvs = Vec::new();
        for n in 0..4 {
            let gz = dir.join(format!("{case}.pv{n}.img.gz"));
            if !gz.exists() {
                continue;
            }
            let out = Command::new("gzip").args(["-dc", gz.to_str().unwrap()]).output().unwrap();
            assert!(out.status.success());
            let p = tmp.join(format!("pv{n}.img"));
            std::fs::write(&p, out.stdout).unwrap();
            let src = rawfscore::disk::FileSource::open(p.to_str().unwrap()).unwrap();
            pvs.extend(pvs_on(&share(Box::new(src)), p.to_str().unwrap()));
        }
        if pvs.is_empty() {
            // The case is listed but its images are not (yet) among the fixtures.
            let _ = std::fs::remove_dir_all(&tmp);
            continue;
        }
        let groups = assemble(pvs);
        for line in expect.lines().filter(|l| l.starts_with(&format!("{case} "))) {
            let f: Vec<&str> = line.split(' ').collect();
            let vg = groups.iter().find(|g| g.name() == f[1]).unwrap_or_else(|| panic!("{case}: group {}", f[1]));
            let src = vg.open_lv(f[2], false).unwrap_or_else(|e| panic!("{case}/{}: {e}", f[2]));
            assert_eq!(src.size().unwrap().to_string(), f[3], "{case}/{}: size", f[2]);
            let data = read_all(&src);
            let hex: String = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, f[4], "{case}/{}: content", f[2]);
            checked += 1;
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
    assert!(checked > 0);
}
