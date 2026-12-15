//! LVM2 as stacked virtual block devices: physical volume labels, the
//! circular metadata area and its newest valid copy, linear, striped,
//! mirror, raid1 and thin logical volumes (reads and writes), refusals,
//! corrupted metadata, filesystems over logical volumes (judged by e2fsck
//! when it exists) and the application's volume list.
//!
//! The physical volumes are built here, byte by byte, from the format
//! (an independent bitwise CRC, no code of the engine); the images made by
//! real LVM2 (`tools/make_lvm_fixtures.sh`) are the judge when present.

use rawfscore::disk::{DiskSource, probe::probe_fs_at};
use rawfscore::fs_core::{FileSystem, FsError};
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};
use rawfscore::vdev_lvm::{self, PvIn, Vg, assemble, pvs_on, share};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// An in-memory device and the tools

#[derive(Clone)]
struct Mem(Arc<Mutex<Vec<u8>>>);

impl Mem {
    fn new(size: usize) -> Mem {
        Mem(Arc::new(Mutex::new(vec![0; size])))
    }
    fn bytes(&self) -> Vec<u8> {
        self.0.lock().unwrap().clone()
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

fn have(t: &str) -> bool {
    let ok = Command::new(t).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok();
    if !ok {
        assert!(std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(), "{t} is required (RAWFS_REQUIRE_TOOLS)");
        eprintln!("skipping: {t} not installed");
    }
    ok
}

fn scratch(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("rawfs-lvm-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    let _ = std::fs::remove_file(&p);
    p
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

// ---------------------------------------------------------------------------
// The format, written independently of the engine

/// Extent size of every test group: 64 sectors (32 KiB).
const EXT: u64 = 64;
const EXT_BYTES: u64 = EXT * 512;
/// The first extent of every PV: 1 MiB in.
const PE_START: u64 = 2048;
const DATA0: u64 = PE_START * 512;
const MDA_OFF: u64 = 4096;
const MDA_SIZE: u64 = 1_044_480;

/// LVM's CRC: the reflected CRC-32, no final inversion, bit by bit.
fn lvm_crc(mut c: u32, data: &[u8]) -> u32 {
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    c
}

fn uuid(n: u32) -> String {
    format!("pvuuid{n:026}")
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

/// Writes the label of a PV (sector 1) with one data area and the given
/// metadata areas.
fn put_label(img: &Mem, uuid: &str, dev_size: u64, mdas: &[(u64, u64)]) {
    let mut sec = [0u8; 512];
    sec[0..8].copy_from_slice(b"LABELONE");
    sec[8..16].copy_from_slice(&1u64.to_le_bytes());
    sec[20..24].copy_from_slice(&32u32.to_le_bytes());
    sec[24..32].copy_from_slice(b"LVM2 001");
    sec[32..64].copy_from_slice(uuid.as_bytes());
    sec[64..72].copy_from_slice(&dev_size.to_le_bytes());
    let mut at = 72;
    let mut area = |o: u64, s: u64, at: &mut usize| {
        sec[*at..*at + 8].copy_from_slice(&o.to_le_bytes());
        sec[*at + 8..*at + 16].copy_from_slice(&s.to_le_bytes());
        *at += 16;
    };
    area(DATA0, 0, &mut at);
    area(0, 0, &mut at);
    for &(o, s) in mdas {
        area(o, s, &mut at);
    }
    area(0, 0, &mut at);
    let crc = lvm_crc(0xf597_a6cf, &sec[20..]);
    sec[16..20].copy_from_slice(&crc.to_le_bytes());
    img.put(512, &sec);
}

/// One copy of the metadata text in the ring: where (from the start of the
/// area), its bytes (without the NUL) and whether its CRC is made wrong.
struct Copy {
    at: u64,
    text: String,
    bad_crc: bool,
}

/// Writes the header of a metadata area at `off` and the copies in its ring
/// (a copy that runs past the end wraps to just after the header); the raw
/// locations list the copies in order.
fn put_mda(img: &Mem, off: u64, size: u64, copies: &[Copy]) {
    let mut h = [0u8; 512];
    h[4..20].copy_from_slice(b" LVM2 x[5A%r0N*>");
    h[20..24].copy_from_slice(&1u32.to_le_bytes());
    h[24..32].copy_from_slice(&off.to_le_bytes());
    h[32..40].copy_from_slice(&size.to_le_bytes());
    for (i, c) in copies.iter().enumerate() {
        let mut bytes = c.text.clone().into_bytes();
        bytes.push(0);
        let first = ((size - c.at) as usize).min(bytes.len());
        img.put(off + c.at, &bytes[..first]);
        if first < bytes.len() {
            img.put(off + 512, &bytes[first..]);
        }
        let mut crc = lvm_crc(0xf597_a6cf, &bytes);
        if c.bad_crc {
            crc ^= 0x1234_5678;
        }
        let at = 40 + i * 24;
        h[at..at + 8].copy_from_slice(&c.at.to_le_bytes());
        h[at + 8..at + 16].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        h[at + 16..at + 20].copy_from_slice(&crc.to_le_bytes());
    }
    let crc = lvm_crc(0xf597_a6cf, &h[4..]);
    h[0..4].copy_from_slice(&crc.to_le_bytes());
    img.put(off, &h);
}

struct PvDef {
    name: &'static str,
    uuid: String,
    pe_count: u64,
}

fn vg_text(name: &str, seqno: u64, pvs: &[PvDef], lvs: &str) -> String {
    let mut t = format!(
        "# Generated by LVM2 version 2.03.11(2) (2021-01-08): Mon Jan  1 00:00:00 2024\n\ncontents = \"Text Format Volume Group\"\nversion = 1\n\ndescription = \"\"\n\ncreation_host = \"test\"\ncreation_time = 1700000000\n\n{name} {{\n\tid = \"{}\"\n\tseqno = {seqno}\n\tformat = \"lvm2\"\n\tstatus = [\"RESIZEABLE\", \"READ\", \"WRITE\"]\n\tflags = []\n\textent_size = {EXT}\n\tmax_lv = 0\n\tmax_pv = 0\n\tmetadata_copies = 0\n\n\tphysical_volumes {{\n",
        dashed(&format!("vguuid{:026}", 1))
    );
    for p in pvs {
        t.push_str(&format!(
            "\n\t\t{} {{\n\t\t\tid = \"{}\"\n\t\t\tdevice = \"/dev/test\"\n\n\t\t\tstatus = [\"ALLOCATABLE\"]\n\t\t\tflags = []\n\t\t\tdev_size = {}\n\t\t\tpe_start = {PE_START}\n\t\t\tpe_count = {}\n\t\t}}\n",
            p.name,
            dashed(&p.uuid),
            PE_START + p.pe_count * EXT,
            p.pe_count
        ));
    }
    t.push_str("\t}\n\n\tlogical_volumes {\n");
    t.push_str(lvs);
    t.push_str("\t}\n}\n");
    t
}

/// A logical volume block of the text.
fn lv(name: &str, visible: bool, segs: &[String]) -> String {
    format!(
        "\n\t\t{name} {{\n\t\t\tid = \"lvid-{name}\"\n\t\t\tstatus = [\"READ\", \"WRITE\"{}]\n\t\t\tflags = []\n\t\t\tsegment_count = {}\n{}\t\t}}\n",
        if visible { ", \"VISIBLE\"" } else { "" },
        segs.len(),
        segs.concat()
    )
}

fn seg(i: usize, start: u64, count: u64, body: &str) -> String {
    format!("\n\t\t\tsegment{i} {{\n\t\t\t\tstart_extent = {start}\n\t\t\t\textent_count = {count}\n\t\t\t\t{body}\n\t\t\t}}\n")
}

fn areas(a: &[(&str, u64)]) -> String {
    a.iter().map(|(n, e)| format!("\"{n}\", {e}")).collect::<Vec<_>>().join(", ")
}

fn linear(i: usize, start: u64, count: u64, pv: &str, first: u64) -> String {
    seg(i, start, count, &format!("type = \"striped\"\n\t\t\t\tstripe_count = 1\n\n\t\t\t\tstripes = [{}]", areas(&[(pv, first)])))
}

fn striped(i: usize, start: u64, count: u64, size: u64, a: &[(&str, u64)]) -> String {
    seg(
        i,
        start,
        count,
        &format!("type = \"striped\"\n\t\t\t\tstripe_count = {}\n\t\t\t\tstripe_size = {size}\n\n\t\t\t\tstripes = [{}]", a.len(), areas(a)),
    )
}

fn mirror(i: usize, start: u64, count: u64, legs: &[(&str, u64)]) -> String {
    seg(
        i,
        start,
        count,
        &format!("type = \"mirror\"\n\t\t\t\tmirror_count = {}\n\t\t\t\tmirror_log = \"m_mlog\"\n\t\t\t\tregion_size = 1024\n\n\t\t\t\tmirrors = [{}]", legs.len(), areas(legs)),
    )
}

/// A PV image of `extents` extents with its label and one metadata area
/// holding `text` as seqno-agnostic committed copy at ring offset 512.
fn new_pv(n: u32, extents: u64) -> Mem {
    let size = PE_START * 512 + extents * EXT_BYTES;
    let img = Mem::new(size as usize);
    put_label(&img, &uuid(n), size, &[(MDA_OFF, MDA_SIZE)]);
    img
}

fn put_text(img: &Mem, text: &str) {
    put_mda(img, MDA_OFF, MDA_SIZE, &[Copy { at: 512, text: text.to_string(), bad_crc: false }]);
}

fn pv_in(img: &Mem, name: &str) -> Vec<PvIn> {
    pvs_on(&share(Box::new(img.clone())), name)
}

fn pv_defs(counts: &[u64]) -> Vec<PvDef> {
    let names = ["pv0", "pv1", "pv2"];
    counts
        .iter()
        .enumerate()
        .map(|(i, &c)| PvDef { name: names[i], uuid: uuid(i as u32), pe_count: c })
        .collect()
}

fn group(imgs: &[&Mem], name: &str) -> Vg {
    let mut pvs = Vec::new();
    for (i, m) in imgs.iter().enumerate() {
        pvs.extend(pv_in(m, &format!("img{i}")));
    }
    assemble(pvs).into_iter().find(|v| v.name() == name).expect("volume group")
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

// ---------------------------------------------------------------------------
// Labels, CRC and the metadata ring

#[test]
fn the_crc_is_lvms_with_its_initial_value() {
    assert_eq!(vdev_lvm::INITIAL_CRC, 0xf597_a6cf);
    assert_eq!(vdev_lvm::crc(0xFFFF_FFFF, b"123456789") ^ 0xFFFF_FFFF, 0xCBF4_3926);
    let data = pattern(1000, 1);
    assert_eq!(vdev_lvm::crc(0xf597_a6cf, &data), lvm_crc(0xf597_a6cf, &data));
}

#[test]
fn a_physical_volume_is_probed_and_its_label_read() {
    let img = new_pv(7, 8);
    assert_eq!(probe_fs_at(&img, 0).as_deref(), Some("lvm2"));
    let l = vdev_lvm::read_label(&img, 0).unwrap();
    assert_eq!(l.uuid, uuid(7));
    assert_eq!(l.data_areas, vec![(DATA0, 0)]);
    assert_eq!(l.meta_areas, vec![(MDA_OFF, MDA_SIZE)]);
    // The label may sit in any of the first four sectors.
    for sector in 0..4u64 {
        let moved = Mem::new(img.bytes().len());
        let mut sec = img.get(512, 512);
        sec[8..16].copy_from_slice(&sector.to_le_bytes());
        let crc = lvm_crc(0xf597_a6cf, &sec[20..]);
        sec[16..20].copy_from_slice(&crc.to_le_bytes());
        moved.put(sector * 512, &sec);
        assert!(vdev_lvm::is_pv(&moved, 0), "label in sector {sector}");
        // A label that says it is in another sector is a copy, not the label.
        let wrong = Mem::new(img.bytes().len());
        wrong.put((sector + 1) % 4 * 512, &sec);
        assert!(!vdev_lvm::is_pv(&wrong, 0), "label in the wrong sector {sector}");
    }
    // A flipped byte breaks the CRC.
    let bad = Mem::new(img.bytes().len());
    bad.put(0, &img.get(0, 4096));
    bad.put(512 + 40, &[0xFF]);
    assert!(!vdev_lvm::is_pv(&bad, 0));
    // Offsets: the same PV inside a partition.
    let big = Mem::new(img.bytes().len() + (1 << 20));
    big.put(1 << 20, &img.bytes());
    assert!(vdev_lvm::is_pv(&big, 1 << 20));
    assert!(!vdev_lvm::is_pv(&big, 0));
}

fn linear_vg_text(seqno: u64, extents: u64) -> String {
    vg_text("vg0", seqno, &pv_defs(&[extents]), &lv("lv0", true, &[linear(1, 0, 4, "pv0", 0)]))
}

#[test]
fn the_newest_valid_copy_of_the_ring_wins() {
    let a = new_pv(0, 8);
    put_text(&a, &linear_vg_text(5, 8));
    assert_eq!(group(&[&a], "vg0").meta.seqno, 5);

    // Two copies in the ring: the first raw location is the committed one.
    put_mda(
        &a,
        MDA_OFF,
        MDA_SIZE,
        &[
            Copy { at: 4096, text: linear_vg_text(6, 8), bad_crc: false },
            Copy { at: 512, text: linear_vg_text(5, 8), bad_crc: false },
        ],
    );
    assert_eq!(group(&[&a], "vg0").meta.seqno, 6);

    // A committed copy whose CRC fails falls back to the other location.
    put_mda(
        &a,
        MDA_OFF,
        MDA_SIZE,
        &[
            Copy { at: 4096, text: linear_vg_text(6, 8), bad_crc: true },
            Copy { at: 512, text: linear_vg_text(5, 8), bad_crc: false },
        ],
    );
    assert_eq!(group(&[&a], "vg0").meta.seqno, 5);

    // Nothing valid: no group.
    put_mda(&a, MDA_OFF, MDA_SIZE, &[Copy { at: 512, text: linear_vg_text(6, 8), bad_crc: true }]);
    assert!(assemble(pv_in(&a, "a")).is_empty());
}

#[test]
fn a_copy_that_wraps_around_the_ring_is_read() {
    let a = new_pv(0, 8);
    let text = linear_vg_text(9, 8);
    // Start so that the end of the text wraps to the start of the ring.
    let at = MDA_SIZE - text.len() as u64 / 2;
    put_mda(&a, MDA_OFF, MDA_SIZE, &[Copy { at, text, bad_crc: false }]);
    let vg = group(&[&a], "vg0");
    assert_eq!(vg.meta.seqno, 9);
    assert!(vg.open_lv("lv0", false).is_ok());
}

#[test]
fn a_physical_volume_with_older_metadata_is_stale_and_blocks_writes() {
    let a = new_pv(0, 8);
    let b = new_pv(1, 8);
    let defs = pv_defs(&[8, 8]);
    let lvs = lv("lv0", true, &[linear(1, 0, 4, "pv0", 0)]);
    put_text(&a, &vg_text("vg0", 4, &defs, &lvs));
    put_text(&b, &vg_text("vg0", 5, &defs, &lvs));
    let vg = group(&[&a, &b], "vg0");
    assert_eq!(vg.meta.seqno, 5);
    assert_eq!(vg.stale, vec!["pv0".to_string()]);
    assert!(vg.open_lv("lv0", false).is_ok());
    let e = vg.open_lv("lv0", true).err().unwrap();
    assert!(refused(&e, "older metadata"), "{e}");
}

#[test]
fn several_groups_are_told_apart() {
    let a = new_pv(0, 8);
    let b = new_pv(5, 8);
    put_text(&a, &linear_vg_text(1, 8));
    let other = vg_text("other", 1, &[PvDef { name: "pv0", uuid: uuid(5), pe_count: 8 }], &lv("x", true, &[linear(1, 0, 2, "pv0", 0)]))
        .replace(&dashed(&format!("vguuid{:026}", 1)), &dashed(&format!("vguuid{:026}", 2)));
    put_text(&b, &other);
    let mut pvs = pv_in(&a, "a");
    pvs.extend(pv_in(&b, "b"));
    let mut names: Vec<String> = assemble(pvs).iter().map(|v| v.name().to_string()).collect();
    names.sort();
    assert_eq!(names, vec!["other", "vg0"]);
}

// ---------------------------------------------------------------------------
// Linear, striped, mirror, raid1

fn fill_data(img: &Mem, seed: u32) -> Vec<u8> {
    let len = (img.bytes().len() as u64 - DATA0) as usize;
    let d = pattern(len, seed);
    img.put(DATA0, &d);
    d
}

#[test]
fn a_linear_volume_across_two_physical_volumes_reads_and_writes() {
    let a = new_pv(0, 8);
    let b = new_pv(1, 8);
    let lvs = lv("lv0", true, &[linear(1, 0, 3, "pv0", 2), linear(2, 3, 4, "pv1", 1)]);
    let text = vg_text("vg0", 1, &pv_defs(&[8, 8]), &lvs);
    put_text(&a, &text);
    put_text(&b, &text);
    let da = fill_data(&a, 11);
    let db = fill_data(&b, 12);
    let vg = group(&[&a, &b], "vg0");
    let infos = vg.lvs();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].name, "lv0");
    assert_eq!(infos[0].size, 7 * EXT_BYTES);
    assert_eq!(infos[0].kind, "linear");
    let lv0 = vg.open_lv("lv0", true).unwrap();
    let mut expect = da[(2 * EXT_BYTES) as usize..(5 * EXT_BYTES) as usize].to_vec();
    expect.extend_from_slice(&db[EXT_BYTES as usize..(5 * EXT_BYTES) as usize]);
    assert_eq!(read_all(&lv0), expect);
    // A read that crosses the end gets what is there.
    let mut tail = [0u8; 100];
    assert_eq!(lv0.read_at(expect.len() as u64 - 40, &mut tail).unwrap(), 40);
    assert_eq!(lv0.read_at(expect.len() as u64, &mut tail).unwrap(), 0);
    // A write across the join lands in both physical volumes.
    let at = 3 * EXT_BYTES - 1000;
    let data = pattern(3000, 77);
    assert_eq!(lv0.write_at(at, &data).unwrap(), 3000);
    expect[at as usize..at as usize + 3000].copy_from_slice(&data);
    assert_eq!(read_all(&lv0), expect);
    assert_eq!(a.get(DATA0 + 2 * EXT_BYTES + at, 1000), data[..1000]);
    assert_eq!(b.get(DATA0 + EXT_BYTES, 2000), data[1000..]);
    // Metadata areas are untouched by the writes.
    assert_eq!(a.get(0, DATA0 as usize), {
        let fresh = new_pv(0, 8);
        put_text(&fresh, &text);
        fresh.get(0, DATA0 as usize)
    });
    // Past the end is an error.
    assert!(lv0.write_at(expect.len() as u64 - 10, &data[..20]).is_err());
}

#[test]
fn a_striped_volume_follows_the_stripe_layout() {
    let a = new_pv(0, 8);
    let b = new_pv(1, 8);
    // 16 extents over two PVs: 8 extents on each, 16-sector (8 KiB) stripes.
    let lvs = lv("st", true, &[striped(1, 0, 16, 16, &[("pv0", 0), ("pv1", 0)])]);
    let text = vg_text("vg0", 1, &pv_defs(&[8, 8]), &lvs);
    put_text(&a, &text);
    put_text(&b, &text);
    let da = fill_data(&a, 21);
    let db = fill_data(&b, 22);
    let vg = group(&[&a, &b], "vg0");
    assert_eq!(vg.lvs()[0].kind, "striped");
    let s = vg.open_lv("st", true).unwrap();
    let chunk = 8192usize;
    let total = 16 * EXT_BYTES as usize;
    let reference = |off: usize| -> u8 {
        let c = off / chunk;
        let phys = (c / 2) * chunk + off % chunk;
        if c.is_multiple_of(2) { da[phys] } else { db[phys] }
    };
    let all = read_all(&s);
    assert_eq!(all.len(), total);
    for off in (0..total).step_by(997) {
        assert_eq!(all[off], reference(off), "byte {off}");
    }
    // An unaligned read across several stripes.
    let mut buf = vec![0u8; 30_000];
    s.read_at(5_000, &mut buf).unwrap();
    for (i, x) in buf.iter().enumerate() {
        assert_eq!(*x, reference(5_000 + i));
    }
    // A write across stripes goes where the layout says.
    let data = pattern(20_000, 5);
    s.write_at(7_777, &data).unwrap();
    for (i, x) in data.iter().enumerate() {
        let off = 7_777 + i;
        let c = off / chunk;
        let phys = (c / 2) * chunk + off % chunk;
        let img = if c.is_multiple_of(2) { &a } else { &b };
        assert_eq!(img.get(DATA0 + phys as u64, 1)[0], *x, "byte {off}");
    }
}

fn mirror_group() -> (Mem, Mem, String) {
    let a = new_pv(0, 8);
    let b = new_pv(1, 8);
    let lvs = [
        lv("m", true, &[mirror(1, 0, 4, &[("m_mimage_0", 0), ("m_mimage_1", 0)])]),
        lv("m_mimage_0", false, &[linear(1, 0, 4, "pv0", 0)]),
        lv("m_mimage_1", false, &[linear(1, 0, 4, "pv1", 0)]),
        lv("m_mlog", false, &[linear(1, 0, 1, "pv0", 4)]),
    ]
    .concat();
    let text = vg_text("vg0", 1, &pv_defs(&[8, 8]), &lvs);
    put_text(&a, &text);
    put_text(&b, &text);
    (a, b, text)
}

#[test]
fn a_mirror_writes_every_leg_and_reads_a_degraded_one() {
    let (a, b, _) = mirror_group();
    let vg = group(&[&a, &b], "vg0");
    // Only the user's volume is listed, not its legs or log.
    let names: Vec<String> = vg.lvs().into_iter().map(|l| l.name).collect();
    assert_eq!(names, vec!["m"]);
    let data = pattern(4 * EXT_BYTES as usize, 31);
    let m = vg.open_lv("m", true).unwrap();
    m.write_at(0, &data).unwrap();
    assert_eq!(a.get(DATA0, data.len()), data);
    assert_eq!(b.get(DATA0, data.len()), data);
    assert_eq!(read_all(&m), data);
    // Make the legs differ: the first leg that reads is the first leg.
    b.put(DATA0, &[0xEE; 16]);
    assert_eq!(read_all(&m), data);

    // The second PV is gone: the volume group is partial; reading works from
    // the leg that remains, writing is refused.
    let vg = group(&[&a], "vg0");
    assert_eq!(vg.missing_pvs(), vec!["pv1".to_string()]);
    let m = vg.open_lv("m", false).unwrap();
    assert_eq!(read_all(&m), data);
    let e = vg.open_lv("m", true).err().unwrap();
    assert!(refused(&e, "partial"), "{e}");
    // The first PV is gone instead: the leg on the second one serves.
    let vg = group(&[&b], "vg0");
    let m = vg.open_lv("m", false).unwrap();
    let got = read_all(&m);
    assert_eq!(&got[..16], &[0xEE; 16]);
    assert_eq!(&got[16..], &data[16..]);
    assert!(vg.open_lv("m", true).is_err());
}

fn raid_sb(position: u32, events: u64, failed: u64, recovery: u64) -> Vec<u8> {
    let mut sb = vec![0u8; 4096];
    sb[0..4].copy_from_slice(&0x6452_6D44u32.to_le_bytes());
    sb[8..12].copy_from_slice(&2u32.to_le_bytes());
    sb[12..16].copy_from_slice(&position.to_le_bytes());
    sb[16..24].copy_from_slice(&events.to_le_bytes());
    sb[24..32].copy_from_slice(&failed.to_le_bytes());
    sb[32..40].copy_from_slice(&recovery.to_le_bytes());
    sb
}

fn raid1_group(sb0: Option<Vec<u8>>, sb1: Option<Vec<u8>>) -> (Mem, Mem) {
    let a = new_pv(0, 8);
    let b = new_pv(1, 8);
    let body = "type = \"raid1\"\n\t\t\t\tdevice_count = 2\n\t\t\t\tregion_size = 1024\n\n\t\t\t\traids = [\"r_rmeta_0\", \"r_rimage_0\", \"r_rmeta_1\", \"r_rimage_1\"]";
    let lvs = [
        lv("r", true, &[seg(1, 0, 4, body)]),
        lv("r_rmeta_0", false, &[linear(1, 0, 1, "pv0", 0)]),
        lv("r_rimage_0", false, &[linear(1, 0, 4, "pv0", 1)]),
        lv("r_rmeta_1", false, &[linear(1, 0, 1, "pv1", 0)]),
        lv("r_rimage_1", false, &[linear(1, 0, 4, "pv1", 1)]),
    ]
    .concat();
    let text = vg_text("vg0", 1, &pv_defs(&[8, 8]), &lvs);
    put_text(&a, &text);
    put_text(&b, &text);
    if let Some(s) = sb0 {
        a.put(DATA0, &s);
    }
    if let Some(s) = sb1 {
        b.put(DATA0, &s);
    }
    (a, b)
}

#[test]
fn a_raid1_reads_the_leg_the_superblocks_trust_and_writes_only_when_all_are_good() {
    // Both legs healthy (recovery offset -1 = in sync): every leg written.
    let (a, b) = raid1_group(Some(raid_sb(0, 10, 0, u64::MAX)), Some(raid_sb(1, 10, 0, u64::MAX)));
    let vg = group(&[&a, &b], "vg0");
    assert_eq!(vg.lvs()[0].kind, "raid1");
    let r = vg.open_lv("r", true).unwrap();
    let data = pattern(4 * EXT_BYTES as usize, 41);
    r.write_at(0, &data).unwrap();
    assert_eq!(a.get(DATA0 + EXT_BYTES, data.len()), data);
    assert_eq!(b.get(DATA0 + EXT_BYTES, data.len()), data);
    assert_eq!(read_all(&r), data);

    // Leg 0 is marked failed in the newest superblock: reads come from leg 1
    // (they differ here), and the volume is not written.
    let (a, b) = raid1_group(Some(raid_sb(0, 9, 0, u64::MAX)), Some(raid_sb(1, 10, 1, u64::MAX)));
    a.put(DATA0 + EXT_BYTES, &vec![0x11; 4096]);
    b.put(DATA0 + EXT_BYTES, &vec![0x22; 4096]);
    let vg = group(&[&a, &b], "vg0");
    let r = vg.open_lv("r", false).unwrap();
    let mut buf = [0u8; 16];
    r.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, [0x22; 16]);
    let e = vg.open_lv("r", true).err().unwrap();
    assert!(refused(&e, "not in sync"), "{e}");

    // A leg still recovering is not trusted either.
    let (a, b) = raid1_group(Some(raid_sb(0, 10, 0, 1 << 20)), Some(raid_sb(1, 10, 0, u64::MAX)));
    a.put(DATA0 + EXT_BYTES, &vec![0x11; 4096]);
    b.put(DATA0 + EXT_BYTES, &vec![0x22; 4096]);
    let vg = group(&[&a, &b], "vg0");
    let r = vg.open_lv("r", false).unwrap();
    r.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, [0x22; 16]);
    assert!(vg.open_lv("r", true).is_err());

    // No superblocks at all: the first leg.
    let (a, b) = raid1_group(None, None);
    a.put(DATA0 + EXT_BYTES, &vec![0x11; 4096]);
    b.put(DATA0 + EXT_BYTES, &vec![0x22; 4096]);
    let vg = group(&[&a, &b], "vg0");
    let r = vg.open_lv("r", false).unwrap();
    r.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, [0x11; 16]);
}

// ---------------------------------------------------------------------------
// dm-thin: a pool built by hand

const MB: usize = 4096;

fn crc32c_raw(mut c: u32, data: &[u8]) -> u32 {
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0x82F6_3B78 } else { c >> 1 };
        }
    }
    c
}

fn bsum(block: &mut [u8], xor: u32) {
    let c = crc32c_raw(0xFFFF_FFFF, &block[4..]) ^ xor;
    block[0..4].copy_from_slice(&c.to_le_bytes());
}

fn bnode(blocknr: u64, leaf: bool, ents: &[(u64, Vec<u8>)], vsize: usize) -> Vec<u8> {
    let mut b = vec![0u8; MB];
    let max = (MB - 32) / (8 + vsize) / 3 * 3;
    b[4..8].copy_from_slice(&(if leaf { 2u32 } else { 1u32 }).to_le_bytes());
    b[8..16].copy_from_slice(&blocknr.to_le_bytes());
    b[16..20].copy_from_slice(&(ents.len() as u32).to_le_bytes());
    b[20..24].copy_from_slice(&(max as u32).to_le_bytes());
    b[24..28].copy_from_slice(&(vsize as u32).to_le_bytes());
    for (i, (k, v)) in ents.iter().enumerate() {
        b[32 + i * 8..40 + i * 8].copy_from_slice(&k.to_le_bytes());
        let at = 32 + max * 8 + i * vsize;
        b[at..at + vsize].copy_from_slice(v);
    }
    bsum(&mut b, 121_107);
    b
}

fn le64v(v: u64) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

fn packed(data: u64, time: u64) -> Vec<u8> {
    le64v((data << 24) | time)
}

fn details(mapped: u64, snapshotted: u32) -> Vec<u8> {
    let mut d = vec![0u8; 24];
    d[0..8].copy_from_slice(&mapped.to_le_bytes());
    d[20..24].copy_from_slice(&snapshotted.to_le_bytes());
    d
}

/// Data block size of the test pool: 128 sectors (64 KiB); 16 data blocks.
const DB: usize = 65_536;
const DATA_BLOCKS: usize = 16;

fn dpat(block: usize) -> Vec<u8> {
    pattern(DB, 1000 + block as u32)
}

/// The pool metadata: devices 1 (origin, a two-level tree), 2 (its snapshot,
/// sharing the old tree), 3 and 4 (own blocks; one data block used twice and
/// one used five times through the overflow tree) and 5 (nothing mapped).
fn thin_metadata(trans_id: u64, needs_check: bool) -> Vec<u8> {
    let mut m = vec![0u8; 64 * MB];
    let put = |m: &mut Vec<u8>, n: usize, b: Vec<u8>| m[n * MB..(n + 1) * MB].copy_from_slice(&b);
    // 1: device details
    put(
        &mut m,
        1,
        bnode(
            1,
            true,
            &[(1, details(3, 2)), (2, details(3, 2)), (3, details(2, 0)), (4, details(2, 0)), (5, details(0, 0))],
            24,
        ),
    );
    // 2: top level of the mapping tree (device -> root of its tree)
    put(
        &mut m,
        2,
        bnode(2, true, &[(1, le64v(4)), (2, le64v(3)), (3, le64v(5)), (4, le64v(6))], 8),
    );
    // 3: the tree device 2 (the snapshot) still has: shared with the old device 1
    put(
        &mut m,
        3,
        bnode(3, true, &[(0, packed(3, 1)), (1, packed(4, 1)), (5, packed(7, 1))], 8),
    );
    // 4: device 1 after it was written once more: two levels, block 1 is new
    put(&mut m, 4, bnode(4, false, &[(0, le64v(9)), (5, le64v(10))], 8));
    put(&mut m, 9, bnode(9, true, &[(0, packed(3, 1)), (1, packed(8, 3))], 8));
    put(&mut m, 10, bnode(10, true, &[(5, packed(7, 1))], 8));
    // 5, 6: devices 3 and 4
    put(&mut m, 5, bnode(5, true, &[(0, packed(9, 3)), (1, packed(10, 3))], 8));
    put(&mut m, 6, bnode(6, true, &[(0, packed(9, 3)), (3, packed(11, 3))], 8));
    // 7: bitmap index (one bitmap, block 8), 12: overflow reference counts
    let mut ie = vec![0u8; 16];
    ie[0..8].copy_from_slice(&8u64.to_le_bytes());
    put(&mut m, 7, bnode(7, true, &[(0, ie)], 16));
    put(&mut m, 12, bnode(12, true, &[(11, 5u32.to_le_bytes().to_vec())], 4));
    // 8: the bitmap: data block -> reference count (3 = look in the tree)
    let mut bm = vec![0u8; MB];
    bm[8..16].copy_from_slice(&8u64.to_le_bytes());
    for (block, count) in [(3u64, 2u64), (4, 1), (7, 2), (8, 1), (9, 2), (10, 1), (11, 3)] {
        let word = 16 + (block / 32) as usize * 8;
        let shift = (block % 32) * 2;
        let mut w = u64::from_le_bytes(bm[word..word + 8].try_into().unwrap());
        w |= ((count >> 1) & 1) << shift;
        w |= (count & 1) << (shift + 1);
        bm[word..word + 8].copy_from_slice(&w.to_le_bytes());
    }
    bsum(&mut bm, 240_779);
    put(&mut m, 8, bm);
    // 0: the superblock
    let mut sb = vec![0u8; MB];
    sb[4..8].copy_from_slice(&(needs_check as u32).to_le_bytes());
    sb[32..40].copy_from_slice(&27_022_010u64.to_le_bytes());
    sb[40..44].copy_from_slice(&2u32.to_le_bytes());
    sb[44..48].copy_from_slice(&3u32.to_le_bytes());
    sb[48..56].copy_from_slice(&trans_id.to_le_bytes());
    sb[64..72].copy_from_slice(&(DATA_BLOCKS as u64).to_le_bytes());
    sb[72..80].copy_from_slice(&7u64.to_le_bytes());
    sb[80..88].copy_from_slice(&7u64.to_le_bytes());
    sb[88..96].copy_from_slice(&12u64.to_le_bytes());
    sb[320..328].copy_from_slice(&2u64.to_le_bytes());
    sb[328..336].copy_from_slice(&1u64.to_le_bytes());
    sb[336..340].copy_from_slice(&128u32.to_le_bytes());
    sb[340..344].copy_from_slice(&8u32.to_le_bytes());
    sb[344..352].copy_from_slice(&64u64.to_le_bytes());
    bsum(&mut sb, 160_774);
    put(&mut m, 0, sb);
    m
}

fn thin_seg(i: usize, count: u64, pool: &str, dev: u64, origin: Option<&str>) -> String {
    let ext = origin.map(|o| format!("\n\t\t\t\texternal_origin = \"{o}\"")).unwrap_or_default();
    seg(i, 0, count, &format!("type = \"thin\"\n\t\t\t\tthin_pool = \"{pool}\"\n\t\t\t\ttransaction_id = {dev}\n\t\t\t\tdevice_id = {dev}{ext}"))
}

/// A PV with the pool (metadata 8 extents, data 32 extents), thin volumes of
/// 16 extents and an ordinary volume `origin` of 16 extents.
fn thin_group(pool_trans: u64, meta_trans: u64, needs_check: bool) -> (Mem, Vec<u8>) {
    let a = new_pv(0, 128);
    let pool = seg(
        1,
        0,
        32,
        &format!("type = \"thin-pool\"\n\t\t\t\tmetadata = \"pool_tmeta\"\n\t\t\t\tpool = \"pool_tdata\"\n\t\t\t\ttransaction_id = {pool_trans}\n\t\t\t\tchunk_size = 128\n\t\t\t\tdiscards = \"passdown\"\n\t\t\t\tzero_new_blocks = 1"),
    );
    let lvs = [
        lv("pool", true, &[pool]),
        lv("pool_tmeta", false, &[linear(1, 0, 8, "pv0", 0)]),
        lv("pool_tdata", false, &[linear(1, 0, 32, "pv0", 8)]),
        lv("origin", true, &[linear(1, 0, 16, "pv0", 40)]),
        lv("thin1", true, &[thin_seg(1, 16, "pool", 1, None)]),
        lv("snap1", true, &[thin_seg(1, 16, "pool", 2, None)]),
        lv("thin3", true, &[thin_seg(1, 16, "pool", 3, None)]),
        lv("thin4", true, &[thin_seg(1, 16, "pool", 4, None)]),
        lv("ext5", true, &[thin_seg(1, 16, "pool", 5, Some("origin"))]),
    ]
    .concat();
    put_text(&a, &vg_text("vg0", 1, &pv_defs(&[128]), &lvs));
    a.put(DATA0, &thin_metadata(meta_trans, needs_check));
    let mut tdata = Vec::new();
    for b in 0..DATA_BLOCKS {
        tdata.extend_from_slice(&dpat(b));
    }
    a.put(DATA0 + 8 * EXT_BYTES, &tdata);
    let origin = fill_origin(&a);
    (a, origin)
}

fn fill_origin(a: &Mem) -> Vec<u8> {
    let d = pattern(16 * EXT_BYTES as usize, 99);
    a.put(DATA0 + 40 * EXT_BYTES, &d);
    d
}

fn block_of(src: &dyn DiskSource, vblock: usize) -> Vec<u8> {
    let mut b = vec![0u8; DB];
    rawfscore::disk::read_exact_at(src, (vblock * DB) as u64, &mut b).unwrap();
    b
}

#[test]
fn thin_volumes_and_snapshots_read_through_the_mapping_trees() {
    let (a, origin) = thin_group(7, 7, false);
    let vg = group(&[&a], "vg0");
    let names: Vec<String> = vg.lvs().into_iter().map(|l| l.name).collect();
    assert_eq!(names, vec!["origin", "thin1", "snap1", "thin3", "thin4", "ext5"], "the pool is not a volume");
    assert_eq!(vg.lvs()[1].kind, "thin");
    let t1 = vg.open_lv("thin1", false).unwrap();
    assert_eq!(t1.size().unwrap(), 16 * EXT_BYTES);
    assert_eq!(block_of(&t1, 0), dpat(3));
    assert_eq!(block_of(&t1, 1), dpat(8));
    assert_eq!(block_of(&t1, 5), dpat(7));
    for v in [2, 3, 4, 6, 7] {
        assert!(block_of(&t1, v).iter().all(|b| *b == 0), "unmapped block {v} reads as zeros");
    }
    // The snapshot still has the old block 1.
    let s1 = vg.open_lv("snap1", false).unwrap();
    assert_eq!(block_of(&s1, 0), dpat(3));
    assert_eq!(block_of(&s1, 1), dpat(4));
    assert_eq!(block_of(&s1, 5), dpat(7));
    // A read across a mapped and an unmapped block.
    let mut buf = vec![0u8; 2 * DB];
    t1.read_at(DB as u64 + 100, &mut buf[..DB]).unwrap();
    assert_eq!(&buf[..DB - 100], &dpat(8)[100..]);
    assert!(buf[DB - 100..DB].iter().all(|b| *b == 0));
    // A thin volume over an external origin reads it where nothing is mapped.
    let e5 = vg.open_lv("ext5", false).unwrap();
    assert_eq!(read_all(&e5), origin);
}

#[test]
fn thin_writes_go_only_to_blocks_that_are_the_volumes_own() {
    let (a, _) = thin_group(7, 7, false);
    let before = a.bytes();
    let vg = group(&[&a], "vg0");
    let t1 = vg.open_lv("thin1", true).unwrap();

    // Block 1 of device 1 was written after the snapshot: its own.
    let data = pattern(500, 3);
    t1.try_write(DB as u64 + 100, &data).unwrap();
    let mut expect = dpat(8);
    expect[100..600].copy_from_slice(&data);
    assert_eq!(block_of(&t1, 1), expect);
    // ... and it is block 8 of the data device that changed, nothing else.
    let after = a.bytes();
    let tdata = DATA0 as usize + 8 * EXT_BYTES as usize;
    for (i, (x, y)) in before.iter().zip(&after).enumerate() {
        if x != y {
            let rel = i.wrapping_sub(tdata);
            assert!((8 * DB + 100..8 * DB + 600).contains(&rel), "byte {i} changed outside the block written");
        }
    }

    // Block 0 is shared with the snapshot (mapped before it): refused.
    let snapshot = a.bytes();
    let e = t1.try_write(10, b"x").err().unwrap();
    assert!(refused(&e, "shared"), "{e}");
    // An unmapped block would need a new mapping: refused.
    let e = t1.try_write(2 * DB as u64, b"x").err().unwrap();
    assert!(refused(&e, "no data block"), "{e}");
    // A write that starts on a good block and ends on a refused one changes nothing.
    let e = t1.try_write(2 * DB as u64 - 10, &[1u8; 20]).err().unwrap();
    assert!(refused(&e, "no data block"), "{e}");
    let e = t1.try_write(DB as u64 - 10, &[1u8; 20]).err().unwrap();
    assert!(refused(&e, "shared"), "{e}");
    assert_eq!(a.bytes(), snapshot, "refused writes leave the pool untouched");
    // Through the DiskSource interface the same refusal is an error.
    let e = t1.write_at(2 * DB as u64, b"x").err().unwrap();
    assert!(e.to_string().contains("LVM2: thin volume 'thin1' block 2 has no data block yet"), "{e}");

    // The snapshot's block 1 holds a block only it uses, but the block was
    // mapped before the snapshot was taken: shared in the kernel's sense.
    let s1 = vg.open_lv("snap1", true).unwrap();
    let e = s1.try_write(DB as u64, b"x").err().unwrap();
    assert!(refused(&e, "snapshot"), "{e}");

    // Device 3 owns both its blocks.
    let t3 = vg.open_lv("thin3", true).unwrap();
    // Block 0 is also used by device 4: two users in the space map.
    let e = t3.try_write(0, b"x").err().unwrap();
    assert!(refused(&e, "has 2 users"), "{e}");
    t3.try_write(DB as u64 + 5, b"hello").unwrap();
    assert_eq!(&block_of(&t3, 1)[5..10], b"hello");
    // Device 4 block 3: the count (5) lives in the overflow tree.
    let t4 = vg.open_lv("thin4", true).unwrap();
    let e = t4.try_write(3 * DB as u64, b"x").err().unwrap();
    assert!(refused(&e, "has 5 users"), "{e}");
    // A thin volume over an external origin has no block of its own.
    let e5 = vg.open_lv("ext5", true).unwrap();
    assert!(refused(&e5.try_write(0, b"x").err().unwrap(), "no data block"));
    // Opened read-only, nothing is written at all.
    let ro = vg.open_lv("thin3", false).unwrap();
    assert!(ro.write_at(DB as u64, b"x").is_err());
}

#[test]
fn a_thin_pool_that_is_not_in_the_state_lvm_expects_is_not_written() {
    // The pool metadata is at another transaction than the LVM metadata says.
    let (a, _) = thin_group(8, 7, false);
    let vg = group(&[&a], "vg0");
    assert!(vg.open_lv("thin1", false).is_ok());
    let e = vg.open_lv("thin1", true).err().unwrap();
    assert!(refused(&e, "transaction"), "{e}");
    // needs_check is set.
    let (a, _) = thin_group(7, 7, true);
    let vg = group(&[&a], "vg0");
    assert!(vg.open_lv("thin1", false).is_ok());
    let e = vg.open_lv("thin1", true).err().unwrap();
    assert!(refused(&e, "thin_check"), "{e}");
    // A damaged superblock is an error for every open, never a panic.
    let (a, _) = thin_group(7, 7, false);
    a.put(DATA0 + 100, &[0xFF]);
    let vg = group(&[&a], "vg0");
    assert!(vg.open_lv("thin1", false).is_err());
    // The ordinary volume next to it is unaffected.
    assert!(vg.open_lv("origin", true).is_ok());
}

// ---------------------------------------------------------------------------
// Corrupted metadata: errors, never panics

#[test]
fn corrupted_images_give_errors_and_never_panic() {
    let (clean, _) = thin_group(7, 7, false);
    let size = clean.bytes().len();
    let mut seed = 0x1234_5678u32;
    let mut next = move || {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        seed
    };
    for round in 0..60 {
        let img = Mem::new(size);
        img.put(0, &clean.bytes());
        // Damage the label, the metadata area header and text, the thin metadata.
        let zones = [(0usize, 2048usize), (MDA_OFF as usize, 8192), (DATA0 as usize, 8 * MB)];
        for _ in 0..(1 + round % 6) {
            let (base, len) = zones[(next() % 3) as usize];
            let at = base + (next() as usize % len);
            img.put(at as u64, &[next() as u8]);
        }
        let mut pvs = pv_in(&img, "x");
        pvs.extend(pv_in(&img, "y"));
        for vg in assemble(pvs) {
            for l in vg.lvs() {
                for w in [false, true] {
                    if let Ok(s) = vg.open_lv(&l.name, w) {
                        let mut buf = vec![0u8; 3 * DB];
                        let _ = s.read_at(0, &mut buf);
                        let _ = s.read_at(5 * DB as u64 + 17, &mut buf);
                        if w {
                            let _ = s.write_at(DB as u64 + 3, b"abc");
                        }
                    }
                }
            }
        }
    }
    // Absurd sizes inside the metadata text allocate nothing.
    let a = new_pv(0, 8);
    let text = linear_vg_text(1, 8).replace("extent_count = 4", "extent_count = 99999999999999999");
    put_text(&a, &text);
    for vg in assemble(pv_in(&a, "a")) {
        assert!(vg.open_lv("lv0", false).is_err());
    }
}

// ---------------------------------------------------------------------------
// Filesystems over logical volumes

fn mkfs_into(file: &Path, mib: u64, dir: &Path) -> bool {
    std::fs::File::create(file).unwrap().set_len(mib << 20).unwrap();
    Command::new("mkfs.ext4")
        .args(["-q", "-F", "-d", dir.to_str().unwrap(), file.to_str().unwrap()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn tree(dir: &Path) {
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("a.bin"), pattern(300_000, 8)).unwrap();
    std::fs::write(dir.join("sub/b.txt"), b"inside a logical volume").unwrap();
}

/// Copies `image` into the logical volume, opens ext4 over it, writes a file
/// and has e2fsck judge what the logical volume holds.
fn exercise_ext4(image: &Path, vg: &Vg, lv: &str, tag: &str) {
    let src = vg.open_lv(lv, true).unwrap();
    let bytes = std::fs::read(image).unwrap();
    assert!(bytes.len() as u64 <= src.size().unwrap());
    src.try_write(0, &bytes).unwrap();
    let mut fs = Ext4Fs::open(Box::new(src), 0, &OpenOptions { allow_dirty: false, writable: true }).unwrap();
    assert_eq!(fs.read_file_all("/a.bin", 1 << 30).unwrap(), pattern(300_000, 8));
    assert_eq!(fs.read_file_all("/sub/b.txt", 99).unwrap(), b"inside a logical volume");
    let d = pattern(120_000, 9);
    fs.write_from("/sub/new.bin", d.len() as u64, &mut &d[..]).unwrap();
    drop(fs);
    // The judge: e2fsck on what the logical volume holds, and the new file there.
    let out = scratch(&format!("ext4out-{tag}"));
    let again = vg.open_lv(lv, false).unwrap();
    std::fs::write(&out, &read_all(&again)[..bytes.len()]).unwrap();
    let st = Command::new("e2fsck").args(["-fn", out.to_str().unwrap()]).status().unwrap();
    assert!(st.success(), "{tag}: e2fsck");
    let o = Command::new("debugfs").args(["-R", "cat /sub/new.bin", out.to_str().unwrap()]).output().unwrap();
    assert!(o.stdout == d, "{tag}: the file written through the logical volume");
    let _ = std::fs::remove_file(&out);
}

#[test]
fn ext4_works_over_linear_striped_and_mirror_volumes() {
    if !(have("mkfs.ext4") && have("e2fsck") && have("debugfs")) {
        return;
    }
    let dir = scratch("tree");
    tree(&dir);
    let image = scratch("ext4img");
    assert!(mkfs_into(&image, 4, &dir));

    // 4 MiB volumes need 128 extents of 32 KiB; PVs of 320 extents each.
    let a = new_pv(0, 320);
    let b = new_pv(1, 320);
    let defs = pv_defs(&[320, 320]);
    let lvs = [
        lv("lin", true, &[linear(1, 0, 100, "pv0", 0), linear(2, 100, 60, "pv1", 0)]),
        lv("str", true, &[striped(1, 0, 128, 16, &[("pv0", 100), ("pv1", 100)])]),
        lv("mir", true, &[mirror(1, 0, 128, &[("mir_mimage_0", 0), ("mir_mimage_1", 0)])]),
        lv("mir_mimage_0", false, &[linear(1, 0, 128, "pv0", 164)]),
        lv("mir_mimage_1", false, &[linear(1, 0, 128, "pv1", 164)]),
    ]
    .concat();
    let text = vg_text("vg0", 1, &defs, &lvs);
    put_text(&a, &text);
    put_text(&b, &text);
    let vg = group(&[&a, &b], "vg0");
    for (lv, tag) in [("lin", "linear"), ("str", "striped"), ("mir", "mirror")] {
        exercise_ext4(&image, &vg, lv, tag);
    }
    // The mirror's two legs hold the same bytes after the engine's writes.
    let l0 = a.get(DATA0 + 164 * EXT_BYTES, 128 * EXT_BYTES as usize);
    let l1 = b.get(DATA0 + 164 * EXT_BYTES, 128 * EXT_BYTES as usize);
    assert!(l0 == l1, "mirror legs differ");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(&image);
}

#[test]
fn the_app_lists_the_logical_volumes_and_opens_them() {
    if !(have("mkfs.ext4") && have("e2fsck")) {
        return;
    }
    let dir = scratch("apptree");
    tree(&dir);
    let image = scratch("appimg");
    assert!(mkfs_into(&image, 4, &dir));
    let bytes = std::fs::read(&image).unwrap();

    // Two physical volumes in one folder; the volume is on the first.
    let folder = scratch("appfolder");
    std::fs::create_dir_all(&folder).unwrap();
    let a = new_pv(0, 256);
    let b = new_pv(1, 64);
    let lvs = [
        lv("data", true, &[linear(1, 0, 128, "pv0", 0)]),
        lv("other", true, &[linear(1, 0, 8, "pv1", 0)]),
    ]
    .concat();
    let text = vg_text("vg0", 1, &pv_defs(&[256, 64]), &lvs);
    put_text(&a, &text);
    put_text(&b, &text);
    a.put(DATA0, &bytes);
    let (pa, pb) = (folder.join("a.img"), folder.join("b.img"));
    std::fs::write(&pa, a.bytes()).unwrap();
    std::fs::write(&pb, b.bytes()).unwrap();

    let open = |path: &Path, write: bool| {
        let mut app = rawfscore::App::default();
        app.source_path = path.to_string_lossy().into_owned();
        app.write_mode = write;
        app.open_source();
        app
    };
    let app = open(&pa, true);
    let t = app.target.as_ref().expect("the logical volume opened");
    assert_eq!(t.kind(), "ext4");
    assert!(t.writable(), "the group is whole: the volume is writable ({})", app.status);
    assert_eq!(t.read_file_all("/sub/b.txt", 99).unwrap(), b"inside a logical volume");
    // Both logical volumes are rows of the selector.
    let rows: Vec<&rawfscore::app::Volume> = app.volumes.iter().filter(|v| v.disk == "LVM2 vg0").collect();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().any(|v| v.name == "data" && v.fs.as_deref() == Some("ext4")));
    assert!(rows.iter().any(|v| v.name == "other" && v.fs.is_none()));
    drop(app);

    // The second physical volume is gone: the volume reads, and a write
    // request is refused with the reason.
    std::fs::remove_file(&pb).unwrap();
    let app = open(&pa, true);
    let t = app.target.as_ref().expect("a partial group still reads");
    assert_eq!(t.kind(), "ext4");
    assert!(!t.writable());
    assert!(app.write_reasons.iter().any(|r| r.contains("partial")), "{:?}", app.write_reasons);
    assert_eq!(t.read_file_all("/sub/b.txt", 99).unwrap(), b"inside a logical volume");
    let _ = std::fs::remove_dir_all(&folder);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(&image);
}

// ---------------------------------------------------------------------------
// Images made by real LVM2 (tools/make_lvm_fixtures.sh)

#[test]
fn images_made_by_lvm2_read_as_the_kernel_reads_them() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/lvm");
    let Ok(expect) = std::fs::read_to_string(dir.join("EXPECT")) else {
        crate::strict::missing("fixtures/lvm");
        return;
    };
    // EXPECT: case vg lv size sha256 (one line per logical volume);
    // <case>.pv<N>.img.gz are the physical volumes of the case.
    let mut cases: Vec<String> = expect.lines().filter_map(|l| l.split(' ').next().map(str::to_string)).collect();
    cases.dedup();
    let mut checked = 0;
    for case in cases {
        let tmp = scratch(&format!("fx-{case}"));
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
        let _ = std::fs::remove_dir_all(&tmp);
    }
    assert!(checked > 0);
}
