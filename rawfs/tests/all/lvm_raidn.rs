//! LVM2 raid0, raid4, raid5, raid6 and raid10 logical volumes (dm-raid):
//! every layout, reads with devices missing, failed or out of date, writes
//! with the parity and the copies kept right, and the refusals.
//!
//! Everything is built here in memory, byte by byte, from the format: the
//! LVM2 label and metadata text, the dm-raid superblocks, the write-intent
//! bitmap, and the placement of the chunks, P and Q (a model of
//! `raid5.c`/`raid10.c` written separately from the engine: slots filled by
//! rule, a bitwise GF(2^8) multiply). No external tool is needed. The images
//! made by the real LVM2 (`fixtures/lvm`, made by its own `gen.sh`) are the
//! final judge when they exist, with each physical volume left out in turn.

use rawfscore::disk::DiskSource;
use rawfscore::fs_core::FsError;
use rawfscore::vdev_lvm::{PvIn, Vg, assemble, pvs_on, share};
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// An in-memory device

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

// ---------------------------------------------------------------------------
// The LVM2 format, written independently of the engine

/// Extent size of every test group: 64 sectors (32 KiB).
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

fn put_label(img: &Mem, uuid: &str, dev_size: u64) {
    let mut sec = [0u8; 512];
    sec[0..8].copy_from_slice(b"LABELONE");
    sec[8..16].copy_from_slice(&1u64.to_le_bytes());
    sec[20..24].copy_from_slice(&32u32.to_le_bytes());
    sec[24..32].copy_from_slice(b"LVM2 001");
    sec[32..64].copy_from_slice(uuid.as_bytes());
    sec[64..72].copy_from_slice(&dev_size.to_le_bytes());
    let mut at = 72;
    for (o, s) in [(DATA0, 0u64), (0, 0), (MDA_OFF, MDA_SIZE), (0, 0)] {
        sec[at..at + 8].copy_from_slice(&o.to_le_bytes());
        sec[at + 8..at + 16].copy_from_slice(&s.to_le_bytes());
        at += 16;
    }
    let crc = lvm_crc(0xf597_a6cf, &sec[20..]);
    sec[16..20].copy_from_slice(&crc.to_le_bytes());
    img.put(512, &sec);
}

fn put_text(img: &Mem, text: &str) {
    let mut h = [0u8; 512];
    h[4..20].copy_from_slice(b" LVM2 x[5A%r0N*>");
    h[20..24].copy_from_slice(&1u32.to_le_bytes());
    h[24..32].copy_from_slice(&MDA_OFF.to_le_bytes());
    h[32..40].copy_from_slice(&MDA_SIZE.to_le_bytes());
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    img.put(MDA_OFF + 512, &bytes);
    let crc = lvm_crc(0xf597_a6cf, &bytes);
    h[40..48].copy_from_slice(&512u64.to_le_bytes());
    h[48..56].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
    h[56..60].copy_from_slice(&crc.to_le_bytes());
    let crc = lvm_crc(0xf597_a6cf, &h[4..]);
    h[0..4].copy_from_slice(&crc.to_le_bytes());
    img.put(MDA_OFF, &h);
}

fn lv_block(name: &str, visible: bool, seg: &str) -> String {
    format!(
        "\n\t\t{name} {{\n\t\t\tid = \"lvid-{name}\"\n\t\t\tstatus = [\"READ\", \"WRITE\"{}]\n\t\t\tflags = []\n\t\t\tsegment_count = 1\n\n\t\t\tsegment1 {{\n\t\t\t\tstart_extent = 0\n{seg}\n\t\t\t}}\n\t\t}}\n",
        if visible { ", \"VISIBLE\"" } else { "" },
    )
}

fn linear_body(count: u64, pv: &str, first: u64) -> String {
    format!("\t\t\t\textent_count = {count}\n\t\t\t\ttype = \"striped\"\n\t\t\t\tstripe_count = 1\n\n\t\t\t\tstripes = [\"{pv}\", {first}]")
}

fn vg_text(pe_counts: &[u64], lvs: &str) -> String {
    let mut t = format!(
        "contents = \"Text Format Volume Group\"\nversion = 1\n\ndescription = \"\"\n\ncreation_host = \"test\"\ncreation_time = 1700000000\n\nvg0 {{\n\tid = \"{}\"\n\tseqno = 1\n\tformat = \"lvm2\"\n\tstatus = [\"RESIZEABLE\", \"READ\", \"WRITE\"]\n\tflags = []\n\textent_size = {EXT}\n\tmax_lv = 0\n\tmax_pv = 0\n\tmetadata_copies = 0\n\n\tphysical_volumes {{\n",
        dashed(&format!("vguuid{:026}", 1))
    );
    for (i, &c) in pe_counts.iter().enumerate() {
        t.push_str(&format!(
            "\n\t\tpv{i} {{\n\t\t\tid = \"{}\"\n\t\t\tdevice = \"/dev/test\"\n\n\t\t\tstatus = [\"ALLOCATABLE\"]\n\t\t\tflags = []\n\t\t\tdev_size = {}\n\t\t\tpe_start = {PE_START}\n\t\t\tpe_count = {c}\n\t\t}}\n",
            dashed(&uuid(i as u32)),
            PE_START + c * EXT
        ));
    }
    t.push_str("\t}\n\n\tlogical_volumes {\n");
    t.push_str(lvs);
    t.push_str("\t}\n}\n");
    t
}

fn new_pv(n: u32, extents: u64) -> Mem {
    let size = PE_START * 512 + extents * EXT_BYTES;
    let img = Mem::new(size as usize);
    put_label(&img, &uuid(n), size);
    img
}

fn group(imgs: &[&Mem]) -> Vg {
    let mut pvs: Vec<PvIn> = Vec::new();
    for (i, m) in imgs.iter().enumerate() {
        pvs.extend(pvs_on(&share(Box::new((*m).clone())), &format!("img{i}")));
    }
    assemble(pvs).into_iter().find(|v| v.name() == "vg0").expect("volume group")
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
// The dm-raid superblock and the write-intent bitmap

const MAX: u64 = u64::MAX;

#[derive(Clone)]
struct Sb {
    n: u32,
    position: u32,
    events: u64,
    failed: u64,
    recovery: u64,
    resync: u64,
    level: u32,
    layout: u32,
    chunk: u32,
    reshape_flags: u32,
    data_offset: u64,
}

impl Sb {
    fn new(n: usize, position: usize, level: u32, layout: u32, chunk: u64) -> Sb {
        Sb {
            n: n as u32,
            position: position as u32,
            events: 10,
            failed: 0,
            recovery: MAX,
            resync: MAX,
            level,
            layout,
            chunk: chunk as u32,
            reshape_flags: 0,
            data_offset: 0,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut b = vec![0u8; 4096];
        b[0..4].copy_from_slice(&0x6452_6D44u32.to_le_bytes());
        b[4..8].copy_from_slice(&1u32.to_le_bytes());
        b[8..12].copy_from_slice(&self.n.to_le_bytes());
        b[12..16].copy_from_slice(&self.position.to_le_bytes());
        b[16..24].copy_from_slice(&self.events.to_le_bytes());
        b[24..32].copy_from_slice(&self.failed.to_le_bytes());
        b[32..40].copy_from_slice(&self.recovery.to_le_bytes());
        b[40..48].copy_from_slice(&self.resync.to_le_bytes());
        b[48..52].copy_from_slice(&self.level.to_le_bytes());
        b[52..56].copy_from_slice(&self.layout.to_le_bytes());
        b[56..60].copy_from_slice(&self.chunk.to_le_bytes());
        b[60..64].copy_from_slice(&self.reshape_flags.to_le_bytes());
        let rp = if self.reshape_flags & 1 != 0 { 1000u64 } else { MAX };
        b[64..72].copy_from_slice(&rp.to_le_bytes());
        b[72..76].copy_from_slice(&self.level.to_le_bytes());
        b[76..80].copy_from_slice(&self.layout.to_le_bytes());
        b[80..84].copy_from_slice(&self.chunk.to_le_bytes());
        b[96..104].copy_from_slice(&self.data_offset.to_le_bytes());
        b
    }
}

/// A write-intent bitmap (version 4) for `sectors` sectors in regions of
/// `region` sectors, with the bits in `dirty` set.
fn bitmap(events: u64, sectors: u64, region: u64, dirty: &[u64]) -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    b[0..4].copy_from_slice(&0x6d74_6962u32.to_le_bytes());
    b[4..8].copy_from_slice(&4u32.to_le_bytes());
    b[24..32].copy_from_slice(&events.to_le_bytes());
    b[40..48].copy_from_slice(&sectors.to_le_bytes());
    b[52..56].copy_from_slice(&((region * 512) as u32).to_le_bytes());
    for &bit in dirty {
        b[256 + (bit / 8) as usize] |= 1 << (bit % 8);
    }
    b
}

// ---------------------------------------------------------------------------
// GF(2^8) and the placement, as a model

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    r
}

fn gpow(k: usize) -> u8 {
    let mut r = 1u8;
    for _ in 0..k {
        r = gmul(r, 2);
    }
    r
}

/// One stripe of a RAID4/5/6 array: the device of P and Q, the device of each
/// data chunk in logical order, and whether the Q coefficients are counted
/// by device number (the DDF layouts) or from the device after Q.
struct Row {
    p: usize,
    q: Option<usize>,
    data: Vec<usize>,
    ddf: bool,
}

fn asc_skip(n: usize, skip: &[usize]) -> Vec<usize> {
    (0..n).filter(|d| !skip.contains(d)).collect()
}

fn cyc(n: usize, from: usize, count: usize) -> Vec<usize> {
    (0..count).map(|i| (from + i) % n).collect()
}

fn model_row(level: u32, layout: u32, n: usize, s: u64) -> Row {
    let su = (s % n as u64) as usize;
    if level == 5 {
        let p = match layout {
            0 | 2 => n - 1 - su,
            1 | 3 => su,
            4 => 0,
            _ => n - 1,
        };
        let data = if layout == 2 || layout == 3 { cyc(n, p + 1, n - 1) } else { asc_skip(n, &[p]) };
        return Row { p, q: None, data, ddf: false };
    }
    if level == 4 {
        return Row { p: n - 1, q: None, data: (0..n - 1).collect(), ddf: false };
    }
    // RAID6
    let s1 = (s % (n as u64 - 1)) as usize;
    let (p, q, data, ddf);
    match layout {
        0 | 1 | 8 | 9 => {
            p = match layout {
                0 => n - 1 - su,
                1 | 8 => su,
                _ => n - 1 - ((s + 1) % n as u64) as usize,
            };
            q = (p + 1) % n;
            data = asc_skip(n, &[p, q]);
            ddf = layout >= 8;
        }
        2 | 3 => {
            p = if layout == 2 { n - 1 - su } else { su };
            q = (p + 1) % n;
            data = cyc(n, p + 2, n - 2);
            ddf = false;
        }
        4 => {
            (p, q) = (0, 1);
            data = asc_skip(n, &[p, q]);
            ddf = false;
        }
        5 => {
            (p, q) = (n - 2, n - 1);
            data = asc_skip(n, &[p, q]);
            ddf = false;
        }
        10 => {
            p = n - 1 - su;
            q = (p + n - 1) % n;
            data = cyc(n, p + 1, n - 2);
            ddf = true;
        }
        16 | 17 => {
            p = if layout == 16 { n - 2 - s1 } else { s1 };
            q = n - 1;
            data = asc_skip(n, &[p, q]);
            ddf = false;
        }
        18 | 19 => {
            p = if layout == 18 { n - 2 - s1 } else { s1 };
            q = n - 1;
            data = (1..n - 1).map(|i| (p + i) % (n - 1)).collect();
            ddf = false;
        }
        _ => {
            (p, q) = (0, n - 1);
            data = asc_skip(n, &[p, q]);
            ddf = false;
        }
    }
    Row { p, q: Some(q), data, ddf }
}

/// The Q coefficient (an exponent of 2) of the data device `dev`.
fn q_exp(row: &Row, n: usize, dev: usize) -> usize {
    if row.ddf {
        return dev;
    }
    let q = row.q.unwrap();
    let d0 = if q == n - 1 { 0 } else { q + 1 };
    let mut k = 0;
    for i in 0..n {
        let d = (d0 + i) % n;
        if d == row.p || d == q {
            continue;
        }
        if d == dev {
            return k;
        }
        k += 1;
    }
    unreachable!()
}

/// Computes P and Q of one stripe from the data columns found on the images.
fn parity_of(row: &Row, n: usize, cols: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
    let len = cols[0].len();
    let (mut p, mut q) = (vec![0u8; len], vec![0u8; len]);
    for (j, &dev) in row.data.iter().enumerate() {
        let g = if row.q.is_some() { gpow(q_exp(row, n, dev)) } else { 1 };
        for i in 0..len {
            p[i] ^= cols[j][i];
            q[i] ^= gmul(g, cols[j][i]);
        }
    }
    (p, q)
}

/// The images of a RAID4/5/6 array holding `data` (each `dev_bytes` long).
fn model_parity_images(level: u32, layout: u32, n: usize, chunk: usize, dev_bytes: usize, data: &[u8]) -> Vec<Vec<u8>> {
    let parity = if level == 6 { 2 } else { 1 };
    let nd = n - parity;
    let mut imgs = vec![vec![0u8; dev_bytes]; n];
    for s in 0..dev_bytes / chunk {
        let row = model_row(level, layout, n, s as u64);
        let mut cols = Vec::new();
        for (j, &dev) in row.data.iter().enumerate() {
            let at = (s * nd + j) * chunk;
            let col = data[at..at + chunk].to_vec();
            imgs[dev][s * chunk..(s + 1) * chunk].copy_from_slice(&col);
            cols.push(col);
        }
        let (p, q) = parity_of(&row, n, &cols);
        imgs[row.p][s * chunk..(s + 1) * chunk].copy_from_slice(&p);
        if let Some(qd) = row.q {
            imgs[qd][s * chunk..(s + 1) * chunk].copy_from_slice(&q);
        }
    }
    imgs
}

/// Whether the images agree with the model for the data they hold: every
/// data chunk where the model puts it and P and Q right.
fn parity_problems(level: u32, layout: u32, n: usize, chunk: usize, imgs: &[Vec<u8>], data: &[u8]) -> Vec<String> {
    let want = model_parity_images(level, layout, n, chunk, imgs[0].len(), data);
    let mut out = Vec::new();
    for (d, (a, b)) in imgs.iter().zip(&want).enumerate() {
        for s in 0..a.len() / chunk {
            if a[s * chunk..(s + 1) * chunk] != b[s * chunk..(s + 1) * chunk] {
                out.push(format!("device {d} stripe {s}"));
            }
        }
    }
    out
}

/// The copies of chunk `c` of a RAID10 volume: (device, offset on it).
/// `kind` 0 near, 1 far, 2 offset; far and offset use the far sets of
/// dm-raid (sets of `copies` devices).
fn r10_copies(kind: u8, n: usize, copies: usize, chunk: usize, dev_bytes: usize, c: usize) -> Vec<(usize, usize)> {
    if kind == 0 {
        return (0..copies)
            .map(|k| {
                let slot = c * copies + k;
                (slot % n, slot / n * chunk)
            })
            .collect();
    }
    let (stripe, dev) = (c / n, c % n);
    let set = dev / copies;
    (0..copies)
        .map(|k| {
            let d = set * copies + (dev % copies + k) % copies;
            if kind == 2 {
                (d, stripe * copies * chunk + k * chunk)
            } else {
                (d, stripe * chunk + k * (dev_bytes / copies))
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// A raid group

#[derive(Clone)]
struct Spec {
    ty: &'static str,
    n: usize,
    /// Chunk in sectors.
    chunk: u64,
    copies: usize,
    /// Extents of the volume.
    ext: u64,
    /// The `_rmeta_` volumes exist.
    meta: bool,
    /// Extents of reshape space before the data in each image.
    lead: u64,
}

impl Spec {
    fn nd(&self) -> usize {
        match self.ty {
            t if t.starts_with("raid6") => self.n - 2,
            t if t.starts_with("raid4") || t.starts_with("raid5") => self.n - 1,
            _ => self.n,
        }
    }
    /// Extents of each image.
    fn img_ext(&self) -> u64 {
        if self.ty.starts_with("raid10") {
            self.ext * self.copies as u64 / self.n as u64
        } else {
            self.ext / self.nd() as u64
        }
    }
    fn len(&self) -> usize {
        (self.ext * EXT_BYTES) as usize
    }
    fn dev_bytes(&self) -> usize {
        (self.img_ext() * EXT_BYTES) as usize
    }
    fn chunk_bytes(&self) -> usize {
        self.chunk as usize * 512
    }
    fn text(&self) -> String {
        let mut raids = Vec::new();
        for i in 0..self.n {
            if self.meta {
                raids.push(format!("\"r_rmeta_{i}\""));
            }
            raids.push(format!("\"r_rimage_{i}\""));
        }
        let mut extra = if self.ty.starts_with("raid10") { format!("\n\t\t\t\tdata_copies = {}", self.copies) } else { String::new() };
        if self.lead > 0 {
            extra.push_str(&format!("\n\t\t\t\tdata_offset = {}", self.lead * EXT));
        }
        // A plain raid0 is written the way LVM2 writes it.
        let (count_key, list_key, region) =
            if self.ty == "raid0" { ("stripe_count", "raid0_lvs", "") } else { ("device_count", "raids", "\n\t\t\t\tregion_size = 1024") };
        let top = format!(
            "\t\t\t\textent_count = {}\n\t\t\t\ttype = \"{}\"\n\t\t\t\t{count_key} = {}\n\t\t\t\tstripe_size = {}{region}{extra}\n\n\t\t\t\t{list_key} = [{}]",
            self.ext,
            self.ty,
            self.n,
            self.chunk,
            raids.join(", ")
        );
        let mut lvs = lv_block("r", true, &top);
        let first = if self.meta { 1 } else { 0 };
        for i in 0..self.n {
            if self.meta {
                lvs.push_str(&lv_block(&format!("r_rmeta_{i}"), false, &linear_body(1, &format!("pv{i}"), 0)));
            }
            lvs.push_str(&lv_block(&format!("r_rimage_{i}"), false, &linear_body(self.img_ext() + self.lead, &format!("pv{i}"), first)));
        }
        vg_text(&vec![self.img_ext() + self.lead + first; self.n], &lvs)
    }
    fn img_at(&self) -> u64 {
        DATA0 + if self.meta { EXT_BYTES } else { 0 } + self.lead * EXT_BYTES
    }
}

/// The PVs of a group whose images hold `images` and whose superblocks are
/// `sbs(i)`.
fn make(spec: &Spec, images: &[Vec<u8>], sbs: &dyn Fn(usize) -> Option<Sb>) -> Vec<Mem> {
    let text = spec.text();
    let first = if spec.meta { 1 } else { 0 };
    (0..spec.n)
        .map(|i| {
            let pv = new_pv(i as u32, spec.img_ext() + spec.lead + first);
            put_text(&pv, &text);
            pv.put(spec.img_at(), &images[i]);
            if spec.meta
                && let Some(sb) = sbs(i)
            {
                pv.put(DATA0, &sb.bytes());
            }
            pv
        })
        .collect()
}

fn refs(pvs: &[Mem]) -> Vec<&Mem> {
    pvs.iter().collect()
}

fn without(pvs: &[Mem], gone: &[usize]) -> Vec<Mem> {
    pvs.iter().enumerate().filter(|(i, _)| !gone.contains(i)).map(|(_, m)| m.clone()).collect()
}

fn raw_images(spec: &Spec, pvs: &[Mem]) -> Vec<Vec<u8>> {
    pvs.iter().map(|p| p.get(spec.img_at(), spec.dev_bytes())).collect()
}

/// Writes through the volume and into the model copy of the data.
fn poke(src: &dyn DiskSource, model: &mut [u8], at: usize, len: usize, seed: u32) {
    let d = pattern(len, seed);
    rawfscore::disk::write_all_at(src, at as u64, &d).unwrap();
    model[at..at + len].copy_from_slice(&d);
}

// ---------------------------------------------------------------------------
// RAID4, 5 and 6

/// Every parity case: (type, md level, layout word, devices).
fn parity_cases() -> Vec<(&'static str, u32, u32, usize)> {
    vec![
        ("raid5_la", 5, 0, 4),
        ("raid5_ra", 5, 1, 4),
        ("raid5_ls", 5, 2, 4),
        ("raid5_rs", 5, 3, 4),
        ("raid5_n", 5, 5, 4),
        ("raid5", 5, 2, 3),
        ("raid5_ls", 5, 2, 2),
        ("raid4", 5, 4, 4),
        ("raid4", 4, 0, 5),
        ("raid6_zr", 6, 8, 5),
        ("raid6", 6, 8, 4),
        ("raid6_nr", 6, 9, 5),
        ("raid6_nc", 6, 10, 5),
        ("raid6_ls_6", 6, 18, 5),
        ("raid6_rs_6", 6, 19, 5),
        ("raid6_la_6", 6, 16, 5),
        ("raid6_ra_6", 6, 17, 5),
        ("raid6_n_6", 6, 5, 6),
        ("raid6_0_6", 6, 20, 5),
    ]
}

fn parity_spec(ty: &'static str, n: usize) -> Spec {
    // 12 extents split evenly over 1 to 4 data devices.
    Spec { ty, n, chunk: 16, copies: 1, ext: 12, meta: true, lead: 0 }
}

fn healthy_sbs(spec: &Spec, level: u32, layout: u32) -> impl Fn(usize) -> Option<Sb> + '_ {
    move |i| Some(Sb::new(spec.n, i, level, layout, spec.chunk))
}

#[test]
fn every_parity_layout_reads_and_writes_as_the_kernel_places_it() {
    for (ty, level, layout, n) in parity_cases() {
        let spec = parity_spec(ty, n);
        assert_eq!(spec.len() % spec.nd(), 0, "{ty}");
        let (ml, my) = (level, layout);
        let data = pattern(spec.len(), 7 + layout);
        let imgs = model_parity_images(ml, my, n, spec.chunk_bytes(), spec.dev_bytes(), &data);
        let pvs = make(&spec, &imgs, &healthy_sbs(&spec, level, layout));
        let vg = group(&refs(&pvs));
        let l = vg.lvs();
        assert_eq!(l.len(), 1, "{ty}");
        assert_eq!(l[0].kind, ty);
        assert_eq!(l[0].size, spec.len() as u64, "{ty}");
        assert!(l[0].unsupported.is_none(), "{ty}: {:?}", l[0].unsupported);
        let r = vg.open_lv("r", false).unwrap_or_else(|e| panic!("{ty} n={n}: {e}"));
        assert_eq!(read_all(&r), data, "{ty} n={n} layout {layout}: read");
        // Reads at odd offsets and lengths.
        for (at, len) in [(1usize, 3usize), (8191, 2), (8192, 8192), (5000, 30_000), (spec.len() - 7, 7)] {
            let mut b = vec![0u8; len];
            rawfscore::disk::read_exact_at(&r, at as u64, &mut b).unwrap();
            assert_eq!(b, data[at..at + len], "{ty}: read {at}+{len}");
        }

        // Writes: inside a chunk, across chunks, a whole stripe, several stripes.
        let w = vg.open_lv("r", true).unwrap_or_else(|e| panic!("{ty} n={n}: {e}"));
        let mut model = data.clone();
        let cb = spec.chunk_bytes();
        let stripe = cb * spec.nd();
        poke(&w, &mut model, 3, 1, 1);
        poke(&w, &mut model, cb - 5, 11, 2);
        poke(&w, &mut model, stripe, stripe, 3);
        poke(&w, &mut model, stripe * 2 + cb / 2, stripe + cb, 4);
        poke(&w, &mut model, 100, 50_000, 5);
        poke(&w, &mut model, spec.len() - 9, 9, 6);
        assert_eq!(read_all(&w), model, "{ty}: read after write");
        let after = raw_images(&spec, &pvs);
        let bad = parity_problems(ml, my, n, cb, &after, &model);
        assert!(bad.is_empty(), "{ty} n={n} layout {layout}: {bad:?}");
        // The superblocks are never touched.
        for (i, pv) in pvs.iter().enumerate() {
            assert_eq!(pv.get(DATA0, 4096), Sb::new(n, i, level, layout, spec.chunk).bytes(), "{ty}: superblock {i}");
        }
        // A fresh open reads the same.
        let vg2 = group(&refs(&pvs));
        assert_eq!(read_all(&vg2.open_lv("r", false).unwrap()), model);
    }
}

#[test]
fn a_degraded_parity_volume_is_rebuilt_from_the_devices_that_remain() {
    for (ty, level, layout, n) in parity_cases() {
        let spec = parity_spec(ty, n);
        let data = pattern(spec.len(), 31 + layout);
        let imgs = model_parity_images(level, layout, n, spec.chunk_bytes(), spec.dev_bytes(), &data);
        let pvs = make(&spec, &imgs, &healthy_sbs(&spec, level, layout));
        let parity = if level == 6 { 2 } else { 1 };
        let mut sets: Vec<Vec<usize>> = (0..n).map(|i| vec![i]).collect();
        if parity == 2 {
            for a in 0..n {
                for b in a + 1..n {
                    sets.push(vec![a, b]);
                }
            }
        }
        for gone in sets {
            let rest = without(&pvs, &gone);
            let rest_refs: Vec<&Mem> = rest.iter().collect();
            let vg = group(&rest_refs);
            assert_eq!(vg.missing_pvs().len(), gone.len());
            let r = vg.open_lv("r", false).unwrap();
            assert_eq!(read_all(&r), data, "{ty} n={n} missing {gone:?}");
            let e = vg.open_lv("r", true).err().unwrap();
            assert!(refused(&e, "partial"), "{e}");
        }
        // One device too many: the chunks on the lost devices cannot be read.
        if n > parity + 1 {
            let gone: Vec<usize> = (0..=parity).collect();
            let rest = without(&pvs, &gone);
            let rest_refs: Vec<&Mem> = rest.iter().collect();
            let vg = group(&rest_refs);
            let r = vg.open_lv("r", false).unwrap();
            let mut b = vec![0u8; spec.len()];
            assert!(rawfscore::disk::read_exact_at(&r, 0, &mut b).is_err(), "{ty}: too many devices missing");
        }
    }
}

#[test]
fn a_device_the_superblocks_call_failed_or_stale_is_rebuilt_not_read() {
    let spec = parity_spec("raid5_ls", 4);
    let data = pattern(spec.len(), 77);
    let imgs = model_parity_images(5, 2, 4, spec.chunk_bytes(), spec.dev_bytes(), &data);
    let case = |tweak: &dyn Fn(usize, &mut Sb)| {
        let pvs = make(&spec, &imgs, &|i| {
            let mut s = Sb::new(4, i, 5, 2, 16);
            tweak(i, &mut s);
            Some(s)
        });
        // Device 1 holds garbage: only a rebuild gives the right data.
        pvs[1].put(spec.img_at(), &vec![0xEE; spec.dev_bytes()]);
        pvs
    };
    // Marked failed in every (newest) superblock.
    let pvs = case(&|_, s| s.failed = 1 << 1);
    let vg = group(&refs(&pvs));
    let r = vg.open_lv("r", false).unwrap();
    assert_eq!(read_all(&r), data);
    assert!(refused(&vg.open_lv("r", true).err().unwrap(), "failed"));
    // Older than the others.
    let pvs = case(&|i, s| {
        if i == 1 {
            s.events = 9;
        }
    });
    let vg = group(&refs(&pvs));
    assert_eq!(read_all(&vg.open_lv("r", false).unwrap()), data);
    assert!(refused(&vg.open_lv("r", true).err().unwrap(), "out of date"));
    // Still being rebuilt.
    let pvs = case(&|i, s| {
        if i == 1 {
            s.recovery = 1000;
        }
    });
    let vg = group(&refs(&pvs));
    assert_eq!(read_all(&vg.open_lv("r", false).unwrap()), data);
    assert!(vg.open_lv("r", true).is_err());
    // A device with no superblock beside devices that have one: a new device.
    let pvs = make(&spec, &imgs, &|i| (i != 1).then(|| Sb::new(4, i, 5, 2, 16)));
    pvs[1].put(spec.img_at(), &vec![0xEE; spec.dev_bytes()]);
    let vg = group(&refs(&pvs));
    assert_eq!(read_all(&vg.open_lv("r", false).unwrap()), data);
    assert!(vg.open_lv("r", true).is_err());
}

#[test]
fn a_parity_volume_is_written_only_when_in_sync_and_clean() {
    let spec = parity_spec("raid5_ls", 4);
    let data = pattern(spec.len(), 5);
    let imgs = model_parity_images(5, 2, 4, spec.chunk_bytes(), spec.dev_bytes(), &data);
    let ok = |i: usize| Some(Sb::new(4, i, 5, 2, 16));

    // No superblocks at all (never activated): readable, not written.
    let pvs = make(&spec, &imgs, &|_| None);
    let vg = group(&refs(&pvs));
    assert_eq!(read_all(&vg.open_lv("r", false).unwrap()), data);
    assert!(refused(&vg.open_lv("r", true).err().unwrap(), "no raid superblock"));

    // An unfinished synchronisation.
    let pvs = make(&spec, &imgs, &|i| {
        let mut s = ok(i).unwrap();
        s.resync = 4096;
        Some(s)
    });
    let vg = group(&refs(&pvs));
    assert_eq!(read_all(&vg.open_lv("r", false).unwrap()), data);
    assert!(refused(&vg.open_lv("r", true).err().unwrap(), "unfinished synchronisation"));

    // The superblock says another layout than the type: the data is read as
    // the superblock says (it is what is on the disks), and not written.
    let alt = model_parity_images(5, 3, 4, spec.chunk_bytes(), spec.dev_bytes(), &data);
    let pvs = make(&spec, &alt, &|i| Some(Sb::new(4, i, 5, 3, 16)));
    let vg = group(&refs(&pvs));
    assert_eq!(read_all(&vg.open_lv("r", false).unwrap()), data);
    assert!(refused(&vg.open_lv("r", true).err().unwrap(), "differs from its raid superblock"));

    // A conversion or reshape in progress: not mapped at all.
    for tweak in [0u8, 1, 2] {
        let pvs = make(&spec, &imgs, &|i| {
            let mut s = ok(i).unwrap();
            match tweak {
                0 => s.reshape_flags = 1,
                1 => s.n = 5,
                _ => s.level = 6,
            }
            Some(s)
        });
        let vg = group(&refs(&pvs));
        let e = vg.open_lv("r", false).err().unwrap();
        assert!(matches!(&e, FsError::Unsupported(m) if m.contains("conversion or reshape")), "{tweak}: {e}");
    }

    // The write-intent bitmap: dirty bits or an old bitmap keep it read only,
    // a clean one does not.
    let sectors = spec.dev_bytes() as u64 / 512;
    for (events, dirty, writable) in [(10u64, vec![], true), (10, vec![3], false), (9, vec![], false), (11, vec![], true)] {
        let pvs = make(&spec, &imgs, &ok);
        for pv in &pvs {
            pv.put(DATA0 + 4096, &bitmap(events, sectors, 64, &dirty));
        }
        let vg = group(&refs(&pvs));
        let r = vg.open_lv("r", writable);
        if writable {
            let w = r.unwrap_or_else(|e| panic!("clean bitmap (events {events}): {e}"));
            rawfscore::disk::write_all_at(&w, 10, &[1, 2, 3]).unwrap();
        } else {
            drop(r);
            assert!(refused(&vg.open_lv("r", true).err().unwrap(), "write-intent bitmap"), "events {events} {dirty:?}");
            assert_eq!(read_all(&vg.open_lv("r", false).unwrap()), data);
        }
    }

    // A bitmap that is not there (no magic) is a volume without one.
    let pvs = make(&spec, &imgs, &ok);
    let vg = group(&refs(&pvs));
    assert!(vg.open_lv("r", true).is_ok());
}

#[test]
fn the_type_alias_raid4_follows_the_superblock_level() {
    // Level 5 with PARITY_0 (the dedicated parity first) and level 4 (the
    // dedicated parity last) are both a "raid4"; the superblock tells which.
    for (level, layout, ml, my, parity_dev) in [(5u32, 4u32, 5u32, 4u32, 0usize), (4, 0, 4, 0, 4)] {
        let spec = parity_spec("raid4", 5);
        let data = pattern(spec.len(), 9);
        let imgs = model_parity_images(ml, my, 5, spec.chunk_bytes(), spec.dev_bytes(), &data);
        // The parity device holds the XOR of the other four.
        let mut x = vec![0u8; spec.chunk_bytes()];
        for d in (0..5).filter(|&d| d != parity_dev) {
            for (a, b) in x.iter_mut().zip(&imgs[d][..spec.chunk_bytes()]) {
                *a ^= *b;
            }
        }
        assert_eq!(x, imgs[parity_dev][..spec.chunk_bytes()]);
        let pvs = make(&spec, &imgs, &|i| Some(Sb::new(5, i, level, layout, 16)));
        let vg = group(&refs(&pvs));
        assert_eq!(read_all(&vg.open_lv("r", false).unwrap()), data, "level {level}");
        let w = vg.open_lv("r", true).unwrap();
        let mut model = data.clone();
        poke(&w, &mut model, 4000, 20_000, 3);
        assert!(parity_problems(ml, my, 5, spec.chunk_bytes(), &raw_images(&spec, &pvs), &model).is_empty(), "level {level}");
    }
    // Without a superblock the kernels of today (and 4.4) mean PARITY_0.
    let spec = parity_spec("raid4", 4);
    let data = pattern(spec.len(), 10);
    let imgs = model_parity_images(5, 4, 4, spec.chunk_bytes(), spec.dev_bytes(), &data);
    let pvs = make(&spec, &imgs, &|_| None);
    let vg = group(&refs(&pvs));
    assert_eq!(read_all(&vg.open_lv("r", false).unwrap()), data);
}

#[test]
fn raid_segments_that_cannot_be_right_are_refused_with_an_error() {
    let good = parity_spec("raid5_ls", 4);
    let data = pattern(good.len(), 2);
    let imgs = model_parity_images(5, 2, 4, good.chunk_bytes(), good.dev_bytes(), &data);
    let sb = |i: usize| Some(Sb::new(4, i, 5, 2, 16));
    // A chunk that is not a power of two.
    let mut s = good.clone();
    s.chunk = 24;
    let pvs = make(&s, &imgs, &|_| None);
    let e = group(&refs(&pvs)).open_lv("r", false).err().unwrap();
    assert!(matches!(e, FsError::Corrupt(_)), "{e}");
    // Images too small for the size of the volume.
    let pvs = make(&good, &imgs, &sb);
    let text = good.text().replace("extent_count = 12\n\t\t\t\ttype = \"raid5_ls\"", "extent_count = 18\n\t\t\t\ttype = \"raid5_ls\"");
    assert_ne!(text, good.text());
    for pv in &pvs {
        put_text(pv, &text);
    }
    let e = group(&refs(&pvs)).open_lv("r", false).err().unwrap();
    assert!(matches!(&e, FsError::Corrupt(m) if m.contains("too small")), "{e}");
    // A type this version does not know is listed as not openable.
    let mut s = good.clone();
    s.ty = "raid5_zz";
    let pvs = make(&s, &imgs, &sb);
    let vg = group(&refs(&pvs));
    assert_eq!(vg.lvs()[0].unsupported.as_deref(), Some("raid5_zz"));
    assert!(vg.open_lv("r", false).is_err());
    // A raid segment whose images are not in the group.
    let text = good.text().replace("r_rimage_3\"]", "r_rimage_9\"]");
    for pv in &pvs {
        put_text(pv, &text);
    }
    let vg = group(&refs(&pvs));
    assert!(vg.lvs()[0].unsupported.is_some());
    // A damaged superblock is not a superblock: the volume reads, not written.
    let pvs = make(&good, &imgs, &sb);
    pvs[2].put(DATA0, &[0u8; 64]);
    let vg = group(&refs(&pvs));
    assert_eq!(read_all(&vg.open_lv("r", false).unwrap()), data);
    assert!(vg.open_lv("r", true).is_err());
}

#[test]
fn the_data_starts_where_the_superblock_says_unless_the_table_says_zero() {
    // Reshape space in front of the data: the images are one extent longer
    // and the superblock keeps `data_offset` (in sectors).
    let mut spec = parity_spec("raid5_ls", 4);
    spec.lead = 1;
    let data = pattern(spec.len(), 12);
    let imgs = model_parity_images(5, 2, 4, spec.chunk_bytes(), spec.dev_bytes(), &data);
    let sb = |i: usize| {
        let mut s = Sb::new(4, i, 5, 2, 16);
        s.data_offset = EXT;
        Some(s)
    };
    let pvs = make(&spec, &imgs, &sb);
    // The leading extent holds something else.
    for pv in &pvs {
        pv.put(DATA0 + EXT_BYTES, &vec![0x5A; EXT_BYTES as usize]);
    }
    let vg = group(&refs(&pvs));
    assert_eq!(read_all(&vg.open_lv("r", false).unwrap()), data);
    let w = vg.open_lv("r", true).unwrap();
    let mut model = data.clone();
    poke(&w, &mut model, 9000, 40_000, 5);
    assert!(parity_problems(5, 2, 4, spec.chunk_bytes(), &raw_images(&spec, &pvs), &model).is_empty());
    assert_eq!(pvs[0].get(DATA0 + EXT_BYTES, 64), vec![0x5A; 64], "the reshape space is not touched");

    // The text says `data_offset = 0` (the reshape space was removed): the
    // data starts at 0 whatever the superblock still says.
    let mut spec0 = spec.clone();
    spec0.lead = 0;
    let pvs = make(&spec0, &imgs, &sb);
    let text = spec.text().replace(&format!("data_offset = {}", EXT), "data_offset = 0");
    let text = text.replace(&format!("extent_count = {}\n\t\t\t\ttype = \"striped\"", spec.img_ext() + 1), &format!("extent_count = {}\n\t\t\t\ttype = \"striped\"", spec.img_ext()));
    for pv in &pvs {
        put_text(pv, &text);
    }
    let vg = group(&refs(&pvs));
    assert_eq!(read_all(&vg.open_lv("r", false).unwrap()), data);
}

// ---------------------------------------------------------------------------
// RAID0

fn raid0_images(n: usize, chunk: usize, dev_bytes: usize, data: &[u8]) -> Vec<Vec<u8>> {
    let mut imgs = vec![vec![0u8; dev_bytes]; n];
    for c in 0..data.len() / chunk {
        let (d, row) = (c % n, c / n);
        imgs[d][row * chunk..(row + 1) * chunk].copy_from_slice(&data[c * chunk..(c + 1) * chunk]);
    }
    imgs
}

#[test]
fn raid0_reads_and_writes_the_stripes() {
    for (ty, meta, n) in [("raid0", false, 3usize), ("raid0_meta", true, 3), ("raid0", false, 2)] {
        let spec = Spec { ty, n, chunk: 32, copies: 1, ext: 12, meta, lead: 0 };
        let data = pattern(spec.len(), 3);
        let imgs = raid0_images(n, spec.chunk_bytes(), spec.dev_bytes(), &data);
        let pvs = make(&spec, &imgs, &|i| Some(Sb::new(n, i, 0, 0, 32)));
        let vg = group(&refs(&pvs));
        assert_eq!(vg.lvs()[0].kind, ty);
        let r = vg.open_lv("r", false).unwrap();
        assert_eq!(read_all(&r), data, "{ty}");
        let w = vg.open_lv("r", true).unwrap();
        let mut model = data.clone();
        poke(&w, &mut model, 7, 100_000, 8);
        poke(&w, &mut model, spec.len() - 5, 5, 9);
        assert_eq!(read_all(&w), model);
        let want = raid0_images(n, spec.chunk_bytes(), spec.dev_bytes(), &model);
        assert_eq!(raw_images(&spec, &pvs), want, "{ty}: placement after write");
        // A device missing: no redundancy, the read fails where the device was
        // needed, and the volume is not written.
        let rest = without(&pvs, &[1]);
        let rest_refs: Vec<&Mem> = rest.iter().collect();
        let vg = group(&rest_refs);
        let r = vg.open_lv("r", false).unwrap();
        let mut b = vec![0u8; 16];
        assert!(rawfscore::disk::read_exact_at(&r, spec.chunk_bytes() as u64, &mut b).is_err());
        rawfscore::disk::read_exact_at(&r, 0, &mut b).unwrap();
        assert_eq!(b, model[..16]);
        assert!(vg.open_lv("r", true).is_err());
    }
}

// ---------------------------------------------------------------------------
// RAID10

fn r10_images(kind: u8, spec: &Spec, data: &[u8]) -> Vec<Vec<u8>> {
    let mut imgs = vec![vec![0u8; spec.dev_bytes()]; spec.n];
    let cb = spec.chunk_bytes();
    for c in 0..data.len() / cb {
        for (d, at) in r10_copies(kind, spec.n, spec.copies, cb, spec.dev_bytes(), c) {
            imgs[d][at..at + cb].copy_from_slice(&data[c * cb..(c + 1) * cb]);
        }
    }
    imgs
}

/// The layout word dm-raid keeps in the superblock.
fn r10_word(kind: u8, copies: u32) -> u32 {
    match kind {
        0 => (1 << 8) | copies,
        1 => (copies << 8) | 1 | (1 << 18),
        _ => (copies << 8) | 1 | (1 << 16) | (1 << 18),
    }
}

fn r10_cases() -> Vec<(&'static str, u8, usize, usize)> {
    vec![
        ("raid10", 0, 4, 2),
        ("raid10_near", 0, 4, 2),
        ("raid10", 0, 3, 2),
        ("raid10", 0, 4, 3),
        ("raid10_far", 1, 4, 2),
        ("raid10_offset", 2, 4, 2),
    ]
}

#[test]
fn raid10_near_far_and_offset_read_degraded_and_write_every_copy() {
    for (ty, kind, n, copies) in r10_cases() {
        for with_sb in [true, false] {
            let spec = Spec { ty, n, chunk: 16, copies, ext: 12, meta: true, lead: 0 };
            assert_eq!(spec.ext * copies as u64 % n as u64, 0);
            let data = pattern(spec.len(), 21 + kind as u32);
            let imgs = r10_images(kind, &spec, &data);
            let word = r10_word(kind, copies as u32);
            let pvs = make(&spec, &imgs, &|i| with_sb.then(|| Sb::new(n, i, 10, word, 16)));
            let vg = group(&refs(&pvs));
            assert_eq!(vg.lvs()[0].kind, ty);
            let r = vg.open_lv("r", false).unwrap_or_else(|e| panic!("{ty} n={n}: {e}"));
            assert_eq!(read_all(&r), data, "{ty} n={n} copies {copies} sb {with_sb}");
            // Every single device may be missing (a chunk always has a copy
            // elsewhere), and with `copies` devices gone only some chunks
            // survive; here one at a time.
            for gone in 0..n {
                let rest = without(&pvs, &[gone]);
                let rest_refs: Vec<&Mem> = rest.iter().collect();
                let vg = group(&rest_refs);
                assert_eq!(read_all(&vg.open_lv("r", false).unwrap()), data, "{ty} n={n} missing {gone}");
            }
            if with_sb {
                let w = vg.open_lv("r", true).unwrap();
                let mut model = data.clone();
                let cb = spec.chunk_bytes();
                poke(&w, &mut model, 5, 3, 1);
                poke(&w, &mut model, cb - 2, 4, 2);
                poke(&w, &mut model, 100, 60_000, 3);
                poke(&w, &mut model, spec.len() - 11, 11, 4);
                assert_eq!(read_all(&w), model, "{ty}: read after write");
                assert_eq!(raw_images(&spec, &pvs), r10_images(kind, &spec, &model), "{ty} n={n}: every copy written");
            } else {
                assert!(refused(&vg.open_lv("r", true).err().unwrap(), "no raid superblock"));
            }
        }
    }
}

#[test]
fn raid10_with_a_failed_device_reads_the_other_copy_and_is_not_written() {
    let spec = Spec { ty: "raid10", n: 4, chunk: 16, copies: 2, ext: 12, meta: true, lead: 0 };
    let data = pattern(spec.len(), 4);
    let imgs = r10_images(0, &spec, &data);
    let pvs = make(&spec, &imgs, &|i| {
        let mut s = Sb::new(4, i, 10, r10_word(0, 2), 16);
        s.failed = 1;
        Some(s)
    });
    pvs[0].put(spec.img_at(), &vec![0xEE; spec.dev_bytes()]);
    let vg = group(&refs(&pvs));
    assert_eq!(read_all(&vg.open_lv("r", false).unwrap()), data);
    assert!(refused(&vg.open_lv("r", true).err().unwrap(), "failed"));
}

#[test]
fn raid10_copy_counts_the_format_does_not_allow_are_not_a_group() {
    // Three copies on two devices: the metadata text is refused whole.
    let spec = Spec { ty: "raid10", n: 2, chunk: 16, copies: 3, ext: 12, meta: true, lead: 0 };
    let pvs = make(&spec, &[vec![], vec![]], &|_| None);
    let mut found: Vec<PvIn> = Vec::new();
    for (i, m) in pvs.iter().enumerate() {
        found.extend(pvs_on(&share(Box::new(m.clone())), &format!("img{i}")));
    }
    assert!(assemble(found).is_empty());
}

// ---------------------------------------------------------------------------
// Real LVM2 images (fixtures/lvm, made by its gen.sh)

fn is_raid_n(kind: &str) -> bool {
    kind.starts_with("raid") && kind != "raid1"
}

/// How many devices of a volume of this kind may be missing.
fn redundancy(kind: &str) -> usize {
    if kind.starts_with("raid6") {
        2
    } else if kind.starts_with("raid0") {
        0
    } else {
        1
    }
}

#[test]
fn raid_volumes_made_by_lvm2_read_whole_and_with_devices_left_out() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/lvm");
    let Ok(expect) = std::fs::read_to_string(dir.join("EXPECT")) else {
        crate::strict::missing("fixtures/lvm");
        return;
    };
    let mut cases: Vec<String> = expect.lines().filter_map(|l| l.split(' ').next().map(str::to_string)).collect();
    cases.dedup();
    let mut checked = 0;
    for case in cases {
        let mut files = Vec::new();
        for n in 0..8 {
            let gz = dir.join(format!("{case}.pv{n}.img.gz"));
            if gz.exists() {
                files.push(gz);
            }
        }
        let lines: Vec<Vec<&str>> =
            expect.lines().filter(|l| l.starts_with(&format!("{case} "))).map(|l| l.split(' ').collect()).collect();
        let tmp = std::env::temp_dir().join(format!("rawfs-lvmraidn-{case}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let mut paths = Vec::new();
        for (n, gz) in files.iter().enumerate() {
            let out = std::process::Command::new("gzip").args(["-dc", gz.to_str().unwrap()]).output().unwrap();
            assert!(out.status.success());
            let p = tmp.join(format!("pv{n}.img"));
            std::fs::write(&p, out.stdout).unwrap();
            paths.push(p);
        }
        let open = |skip: &[usize]| -> Vec<Vg> {
            let mut pvs = Vec::new();
            for (n, p) in paths.iter().enumerate() {
                if skip.contains(&n) {
                    continue;
                }
                let src = rawfscore::disk::FileSource::open(p.to_str().unwrap()).unwrap();
                pvs.extend(pvs_on(&share(Box::new(src)), p.to_str().unwrap()));
            }
            assemble(pvs)
        };
        let sha = |data: &[u8]| -> String {
            let d = rawfscore::crypto::hash::digest(rawfscore::crypto::hash::HashAlg::Sha256, data);
            d.iter().map(|b| format!("{b:02x}")).collect()
        };
        let whole = open(&[]);
        for f in &lines {
            let Some(vg) = whole.iter().find(|g| g.name() == f[1]) else { continue };
            let Some(info) = vg.lvs().into_iter().find(|l| l.name == f[2]) else { continue };
            if !is_raid_n(&info.kind) {
                continue;
            }
            let src = vg.open_lv(f[2], false).unwrap_or_else(|e| panic!("{case}/{}: {e}", f[2]));
            assert_eq!(read_all(&src).len().to_string(), f[3], "{case}/{}: size", f[2]);
            assert_eq!(sha(&read_all(&src)), f[4], "{case}/{} ({}): content", f[2], info.kind);
            checked += 1;
            // Each allowed set of physical volumes left out in turn.
            let red = redundancy(&info.kind);
            let n = paths.len();
            let mut sets: Vec<Vec<usize>> = Vec::new();
            if red >= 1 {
                sets.extend((0..n).map(|i| vec![i]));
            }
            if red >= 2 {
                for a in 0..n {
                    for b in a + 1..n {
                        sets.push(vec![a, b]);
                    }
                }
            }
            for gone in sets {
                let groups = open(&gone);
                let Some(vg) = groups.iter().find(|g| g.name() == f[1]) else { continue };
                let src = vg.open_lv(f[2], false).unwrap_or_else(|e| panic!("{case}/{} without {gone:?}: {e}", f[2]));
                assert_eq!(sha(&read_all(&src)), f[4], "{case}/{} ({}) without {gone:?}", f[2], info.kind);
                checked += 1;
            }
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
    if checked == 0 {
        crate::strict::missing("fixtures/lvm raid0/4/5/6/10 cases");
    }
}
