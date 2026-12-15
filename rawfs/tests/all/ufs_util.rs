//! Shared helpers for the UFS tests: fixtures made by FreeBSD, the
//! manifest FreeBSD wrote for each, a power-cut source, and an independent
//! consistency checker that models what `fsck_ffs -p` accepts.
//!
//! The checker parses the volume on its own (it does not use the engine)
//! and sorts what it finds into "fatal" (what `fsck_ffs -p` stops on, or
//! what soft updates never allow: a name pointing at a free inode, a block
//! used twice or marked free, a count too low) and "fixable" (leaked
//! blocks or inodes, counts too high, stale summaries, which `fsck_ffs -p`
//! repairs without asking). A volume after a successful operation must have
//! neither.


use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use rawfscore::disk::FileSource;
use rawfscore::fs_engine::Engine;

pub fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/ufs")
}

/// A fixture image decompressed into a temporary file.
pub struct Img(pub PathBuf);

impl Drop for Img {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Img {
    pub fn path(&self) -> &Path {
        &self.0
    }
    pub fn s(&self) -> &str {
        self.0.to_str().unwrap()
    }
    pub fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.0).unwrap()
    }
}

static SEQ: AtomicUsize = AtomicUsize::new(0);

/// Unpacks `fixtures/ufs/<name>.img.gz`; `None` (with a note) when missing.
pub fn fixture(name: &str) -> Option<Img> {
    let gz = fixture_dir().join(format!("{name}.img.gz"));
    let Ok(data) = std::fs::read(&gz) else {
        eprintln!(
            "skipping: fixture {} missing (tools/make_test_images_ufs.sh)",
            gz.display()
        );
        crate::strict::missing(name);
        return None;
    };
    let raw = gunzip(&data);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!("rawfs-ufs-{}-{name}-{n}.img", std::process::id()));
    std::fs::write(&p, raw).unwrap();
    Some(Img(p))
}

pub fn gunzip(data: &[u8]) -> Vec<u8> {
    assert!(
        data.len() > 18 && data[0] == 0x1f && data[1] == 0x8b,
        "not gzip"
    );
    let flg = data[3];
    let mut p = 10;
    if flg & 4 != 0 {
        p += 2 + usize::from(u16::from_le_bytes([data[p], data[p + 1]]));
    }
    for bit in [8u8, 16] {
        if flg & bit != 0 {
            while data[p] != 0 {
                p += 1;
            }
            p += 1;
        }
    }
    if flg & 2 != 0 {
        p += 2;
    }
    miniz_oxide::inflate::decompress_to_vec(&data[p..data.len() - 8]).expect("inflate")
}

fn crc32(data: &[u8]) -> u32 {
    let mut t = [0u32; 256];
    for (i, e) in t.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *e = c;
    }
    let mut c = !0u32;
    for &b in data {
        c = t[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

/// gzip of `data` (for images handed to the FreeBSD judge).
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    out.extend(miniz_oxide::deflate::compress_to_vec(data, 6));
    out.extend(crc32(data).to_le_bytes());
    out.extend((data.len() as u32).to_le_bytes());
    out
}

/// When `UFS_JUDGE_DIR` is set, keeps a gzip copy of `img` there under
/// `name` for `tools/judge_ufs.sh`.
pub fn export(img: &Path, name: &str) {
    if let Ok(dir) = std::env::var("UFS_JUDGE_DIR") {
        let dir = PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = std::fs::read(img).unwrap();
        std::fs::write(dir.join(format!("{name}.img.gz")), gzip(&data)).unwrap();
    }
}

pub fn open_ro(img: &Img) -> Box<dyn Engine> {
    let src = FileSource::open(img.s()).expect("open");
    rawfscore::fs_ufs::open(Box::new(src), 0, false).expect("open ufs")
}

pub fn open_rw(img: &Img) -> Box<dyn Engine> {
    let src = FileSource::open_rw(img.s()).expect("open");
    rawfscore::fs_ufs::open(Box::new(src), 0, true).expect("open ufs rw")
}

/// One line of a FreeBSD manifest.
#[derive(Clone, Debug)]
pub struct Item {
    pub kind: String,
    pub path: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub flags: u32,
    pub size: u64,
    pub ino: u32,
    pub sha256: String,
    pub link: String,
}

pub struct Manifest {
    pub items: Vec<Item>,
    /// (path, namespace, name) -> value
    pub attrs: Vec<(String, String, String, Vec<u8>)>,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

pub fn manifest(name: &str) -> Option<Manifest> {
    let text = std::fs::read(fixture_dir().join(format!("{name}.manifest"))).ok()?;
    Some(parse_manifest(&String::from_utf8_lossy(&text)))
}

/// Undoes FreeBSD's `\ooo` escapes of non-ASCII bytes in paths.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = u32::from(b[i + 1] - b'0') * 64
                + u32::from(b[i + 2] - b'0') * 8
                + u32::from(b[i + 3] - b'0');
            out.push(v as u8);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses what the guest's `manifest` function wrote: `stat` lines
/// (type|path|mode|uid|gid|flags|size|nlink|ino), `H|path|sha256`,
/// `L|path|target` and `X|path|namespace|name|hex`.
pub fn parse_manifest(text: &str) -> Manifest {
    let mut items: Vec<Item> = Vec::new();
    let mut attrs = Vec::new();
    let mut hashes = HashMap::new();
    let mut links = HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('|').collect();
        match f[0] {
            "X" if f.len() >= 4 => {
                let path = unescape(f[1].trim_start_matches('.'));
                attrs.push((
                    path,
                    f[2].into(),
                    f[3].into(),
                    unhex(f.get(4).unwrap_or(&"")),
                ));
            }
            "H" => {
                hashes.insert(unescape(f[1].trim_start_matches('.')), f[2..].join("|"));
            }
            "L" => {
                links.insert(unescape(f[1].trim_start_matches('.')), f[2..].join("|"));
            }
            _ if f.len() >= 9 => {
                let mut path = f[1].trim_start_matches('.').to_string();
                if f[0] == "Symbolic Link"
                    && let Some((a, _)) = path.split_once(" -> ")
                {
                    path = a.to_string();
                }
                items.push(Item {
                    kind: f[0].into(),
                    path,
                    mode: u32::from_str_radix(f[2], 8).unwrap(),
                    uid: f[3].parse().unwrap(),
                    gid: f[4].parse().unwrap(),
                    flags: u32::from_str_radix(f[5], 8).unwrap(),
                    size: f[6].parse().unwrap(),
                    ino: f[8].parse().unwrap(),
                    sha256: String::new(),
                    link: String::new(),
                });
            }
            _ => {}
        }
    }
    for it in &mut items {
        if let Some(h) = hashes.get(&it.path) {
            it.sha256 = h.clone();
        }
        if let Some(l) = links.get(&it.path) {
            it.link = l.clone();
        }
    }
    Manifest { items, attrs }
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of a whole file, read in 4 MiB pieces (some fixtures hold 3 GB sparse files).
pub fn file_sha256(fs: &dyn Engine, path: &str) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    let mut off = 0u64;
    let mut buf = vec![0u8; 4 << 20];
    loop {
        let n = fs.read_file(path, off, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        off += n as u64;
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}


pub fn open_cut(path: &Path, left: usize) -> Box<dyn Engine> {
    let src = crate::cut::cut_source(path, left);
    rawfscore::fs_ufs::open(Box::new(src), 0, true).expect("open ufs")
}

/// Like `open_cut`, but the open itself may be cut: a dirty log is replayed
/// by `open`, and the power can fail in the middle of that replay (the error
/// is then the cut, and the volume must still be replayable from the disk).
pub fn try_open_cut(path: &Path, left: usize) -> Option<Box<dyn Engine>> {
    let src = crate::cut::cut_source(path, left);
    match rawfscore::fs_ufs::open(Box::new(src), 0, true) {
        Ok(fs) => Some(fs),
        Err(e) if e.to_string().contains("power cut") => None,
        Err(e) => panic!("open ufs: {e}"),
    }
}

// ---------------------------------------------------------------------------
// The independent checker.

#[derive(Default, Debug)]
pub struct Report {
    pub fatal: Vec<String>,
    pub fixable: Vec<String>,
    pub files: usize,
    pub dirs: usize,
}

impl Report {
    pub fn clean(&self) -> bool {
        self.fatal.is_empty() && self.fixable.is_empty()
    }
}

struct V<'a> {
    d: &'a [u8],
    be: bool,
}

impl V<'_> {
    fn u16(&self, o: usize) -> u16 {
        let b = [self.d[o], self.d[o + 1]];
        if self.be {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        }
    }
    fn u32(&self, o: usize) -> u32 {
        let b: [u8; 4] = self.d[o..o + 4].try_into().unwrap();
        if self.be {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    }
    fn u64(&self, o: usize) -> u64 {
        let b: [u8; 8] = self.d[o..o + 8].try_into().unwrap();
        if self.be {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        }
    }
}

fn crc32c(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0x82F6_3B78
            } else {
                c >> 1
            };
        }
    }
    c
}

/// Checks the UFS volume in `img` (superblock at 64 KiB or 8 KiB).
pub fn check(img: &[u8]) -> Report {
    let mut rep = Report::default();
    let (sbo, be) = [65536usize, 8192]
        .iter()
        .flat_map(|&o| [(o, false), (o, true)])
        .find(|&(o, be)| {
            let v = V { d: img, be };
            img.len() > o + 1376 && [0x19540119, 0x011954, 0x19012038].contains(&v.u32(o + 1372))
        })
        .expect("no superblock");
    let sv = V {
        d: &img[sbo..sbo + 8192],
        be,
    };
    let ufs2 = [0x19540119, 0x19012038].contains(&sv.u32(1372));
    let ncg = sv.u32(44) as u64;
    let bsize = sv.u32(48) as u64;
    let fsize = sv.u32(52) as u64;
    let frag = sv.u32(56) as u64;
    let sblkno = sv.u32(8) as u64;
    let cblkno = sv.u32(12) as u64;
    let iblkno = sv.u32(16) as u64;
    let dblkno = sv.u32(20) as u64;
    let ipg = sv.u32(184) as u64;
    let fpg = sv.u32(188) as u64;
    let cgsize = sv.u32(160) as usize;
    let sbsize = sv.u32(104) as usize;
    let isz: u64 = if ufs2 { 256 } else { 128 };
    let inopb = bsize / isz;
    let nindir = bsize / if ufs2 { 8 } else { 4 };
    let size = if ufs2 || sv.u32(860) == bsize as u32 {
        sv.u64(1080)
    } else {
        sv.u32(36) as u64
    };
    let csaddr = if ufs2 || sv.u32(860) == bsize as u32 {
        sv.u64(1096)
    } else {
        sv.u32(152) as u64
    };
    let cssize = sv.u32(156) as u64;
    // (an old superblock keeps rotational tables where fs_flags sits)
    let flags = if ufs2 || sv.d[211] & 0x80 != 0 { sv.u32(1312) } else { 0 };
    let ck = if flags & 0x200 != 0 { sv.u32(1308) } else { 0 };
    let old_dirfmt = !ufs2 && (sv.u32(1324) as i32) < 2;
    let maxsym = if old_dirfmt { 0 } else { sv.u32(1320) as u64 };
    let contig = sv.u32(1316) as usize;
    // The soft-dependencies bit (flags & 2) does not change the verdict.
    if ck & 1 != 0 {
        let mut c = img[sbo..sbo + sbsize].to_vec();
        c[1304..1308].fill(0);
        if crc32c(&c) != sv.u32(1304) {
            rep.fatal.push("superblock check-hash".into());
        }
    }
    if sv.d[209] == 0 {
        rep.fixable.push("superblock not clean".into());
    }
    // FreeBSD-made volumes: no stagger. An old UFS1 volume (NetBSD 1.x,
    // 4.3BSD format) staggers its groups: cgbase + cgoffset * (c & ~cgmask).
    let (cgoff, cgmask) = if ufs2 {
        (0, 0)
    } else {
        (sv.u32(24) as u64, sv.u32(28) as u64)
    };
    let cgstart = |c: u64| fpg * c + cgoff * (c & !cgmask & 0xffff_ffff);
    let fr = |a: u64, n: usize| &img[(a * fsize) as usize..(a * fsize) as usize + n];
    // Cylinder groups.
    struct G {
        raw: Vec<u8>,
        iused: usize,
        free: usize,
        ndblk: u64,
        initediblk: u64,
    }
    let mut groups = Vec::new();
    for c in 0..ncg {
        let raw = fr(cgstart(c) + cblkno, cgsize).to_vec();
        let v = V { d: &raw, be };
        if v.u32(4) != 0x090255 {
            rep.fatal.push(format!("cg {c} magic"));
            return rep;
        }
        if ck & 2 != 0 {
            let mut copy = raw.clone();
            copy[132..136].fill(0);
            if crc32c(&copy) != v.u32(132) {
                rep.fatal.push(format!("cg {c} check-hash"));
            }
        }
        let g = G {
            iused: v.u32(92) as usize,
            free: v.u32(96) as usize,
            ndblk: v.u32(20) as u64,
            initediblk: if ufs2 { v.u32(120) as u64 } else { ipg },
            raw,
        };
        groups.push(g);
    }
    let bit = |m: &[u8], off: usize, i: u64| m[off + (i / 8) as usize] & (1 << (i % 8)) != 0;
    // used map of fragments
    let mut used = vec![false; size as usize];
    for c in 0..ncg {
        let start = if c == 0 {
            cgstart(0)
        } else {
            cgstart(c) + sblkno
        };
        for a in start..(cgstart(c) + dblkno).min(size) {
            used[a as usize] = true;
        }
    }
    for a in csaddr..csaddr + cssize.div_ceil(fsize) {
        used[a as usize] = true;
    }
    let mut owner: HashMap<u64, u64> = HashMap::new();
    // Inodes.
    struct I {
        mode: u16,
        nlink: u16,
        size: u64,
        db: Vec<u64>,
        ib: Vec<u64>,
    }
    let mut inodes: HashMap<u64, I> = HashMap::new();
    for c in 0..ncg {
        let g = &groups[c as usize];
        for i in 0..g.initediblk.min(ipg) {
            let ino = c * ipg + i;
            let off =
                ((cgstart(c) + iblkno + (i / inopb) * frag) * fsize + (i % inopb) * isz) as usize;
            let raw = &img[off..off + isz as usize];
            let v = V { d: raw, be };
            let mode = v.u16(0);
            let mut db = Vec::new();
            let mut ib = Vec::new();
            for k in 0..12 {
                db.push(if ufs2 {
                    v.u64(112 + 8 * k)
                } else {
                    v.u32(40 + 4 * k) as u64
                });
            }
            for k in 0..3 {
                ib.push(if ufs2 {
                    v.u64(208 + 8 * k)
                } else {
                    v.u32(88 + 4 * k) as u64
                });
            }
            let isize = if ufs2 { v.u64(16) } else { v.u64(8) };
            let inuse = bit(&g.raw, g.iused, i);
            if mode == 0 {
                if ino >= 2 && (isize != 0 || db.iter().chain(&ib).any(|&x| x != 0)) {
                    rep.fatal.push(format!("partially allocated inode {ino}"));
                }
                if inuse && ino >= 2 {
                    rep.fixable
                        .push(format!("inode {ino} marked used but free"));
                }
                continue;
            }
            if !inuse {
                rep.fatal
                    .push(format!("inode {ino} in use but free in the bitmap"));
            }
            if ufs2 && ck & 4 != 0 {
                let mut copy = raw.to_vec();
                copy[244..248].fill(0);
                if crc32c(&copy) != v.u32(244) {
                    rep.fatal.push(format!("inode {ino} check-hash"));
                }
            }
            inodes.insert(
                ino,
                I {
                    mode,
                    nlink: v.u16(2),
                    size: isize,
                    db,
                    ib,
                },
            );
            // blocks
            let blocks_field = if ufs2 { v.u64(24) } else { v.u32(104) as u64 };
            let kind = mode & 0o170000;
            let mut count = 0u64;
            let mut claim = |a: u64, n: u64, rep: &mut Report, used: &mut Vec<bool>| {
                for x in a..a + n {
                    if x >= size {
                        rep.fatal
                            .push(format!("inode {ino}: block {x} out of range"));
                        return;
                    }
                    if used[x as usize] {
                        rep.fatal.push(format!(
                            "inode {ino}: block {x} used twice ({:?})",
                            owner.get(&x)
                        ));
                        return;
                    }
                    used[x as usize] = true;
                    owner.insert(x, ino);
                    let c = x / fpg;
                    let g = &groups[c as usize];
                    if bit(&g.raw, g.free, x - fpg * c) {
                        rep.fatal
                            .push(format!("inode {ino}: block {x} in use but marked free"));
                    }
                }
            };
            let shortlink = kind == 0o120000 && isize < maxsym;
            // A snapshot's block map holds BLK_NOCOPY (1) and BLK_SNAP (2)
            // markers (ffs_snapshot.c); they are not block addresses and
            // fsck_ffs skips them in pass 1.
            let snap_file = kind == 0o100000
                && (if ufs2 { v.u32(88) } else { v.u32(100) }) & 0x0020_0000 != 0;
            let marker = |a: u64| snap_file && (a == 1 || a == 2);
            if !shortlink && kind != 0o020000 && kind != 0o060000 {
                let ndb = isize.div_ceil(bsize);
                for (k, &a) in inodes[&ino].db.iter().enumerate() {
                    let k = k as u64;
                    if marker(a) {
                        continue;
                    }
                    if a == 0 {
                        if kind == 0o040000 && k < ndb {
                            rep.fatal.push(format!("directory {ino} has a hole"));
                        }
                        continue;
                    }
                    if k >= ndb {
                        rep.fatal
                            .push(format!("inode {ino}: direct block past the end"));
                        continue;
                    }
                    let n = if k + 1 < ndb || isize % bsize == 0 || ndb > 12 {
                        frag
                    } else {
                        (isize % bsize).div_ceil(fsize)
                    };
                    claim(a, n, &mut rep, &mut used);
                    count += n;
                }
                let mut lastalloc: i64 = -1;
                for (k, &a) in inodes[&ino].db.iter().enumerate() {
                    if a != 0 {
                        lastalloc = k as i64;
                    }
                }
                let mut span = nindir;
                let mut first = 12u64;
                for level in 0..3usize {
                    let a = inodes[&ino].ib[level];
                    if a != 0 {
                        // walk
                        let mut stack = vec![(a, level, first, span)];
                        while let Some((blk, lv, f0, sp)) = stack.pop() {
                            claim(blk, frag, &mut rep, &mut used);
                            count += frag;
                            if blk >= size {
                                continue;
                            }
                            let unit = sp / nindir;
                            let data = fr(blk, bsize as usize);
                            let v = V { d: data, be };
                            for j in 0..nindir {
                                let p = if ufs2 {
                                    v.u64((j * 8) as usize)
                                } else {
                                    v.u32((j * 4) as usize) as u64
                                };
                                if p == 0 || (lv == 0 && marker(p)) {
                                    continue;
                                }
                                let lbn = f0 + j * unit;
                                if lbn * bsize >= isize {
                                    rep.fatal.push(format!(
                                        "inode {ino}: pointer past the end (lbn {lbn})"
                                    ));
                                    continue;
                                }
                                if lv == 0 {
                                    claim(p, frag, &mut rep, &mut used);
                                    count += frag;
                                    lastalloc = lastalloc.max(lbn as i64);
                                } else {
                                    stack.push((p, lv - 1, lbn, unit));
                                }
                            }
                        }
                    }
                    first += span;
                    span = span.saturating_mul(nindir);
                }
                if isize > 0 && (lastalloc + 1) as u64 * bsize < isize && kind != 0o100000 {
                    if isize <= 12 * bsize {
                        rep.fatal
                            .push(format!("inode {ino}: size past the allocated end"));
                    } else {
                        rep.fixable
                            .push(format!("inode {ino}: size past the allocated end"));
                    }
                }
            }
            if ufs2 {
                let ext = v.u32(92) as u64;
                for k in 0..2u64 {
                    let a = v.u64(96 + 8 * k as usize);
                    if a != 0 && k * bsize < ext {
                        let n = (ext - k * bsize).min(bsize).div_ceil(fsize);
                        claim(a, n, &mut rep, &mut used);
                        count += n;
                    }
                }
            }
            if count * fsize / 512 != blocks_field {
                rep.fixable.push(format!(
                    "inode {ino}: block count {blocks_field} should be {}",
                    count * fsize / 512
                ));
            }
        }
    }
    // Directories.
    let mut refs: HashMap<u64, u32> = HashMap::new();
    let mut parent_of: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut dotdot: HashMap<u64, u64> = HashMap::new();
    let mut children: HashMap<u64, Vec<u64>> = HashMap::new();
    let read_file = |ino: &I| -> Vec<u8> {
        let mut out = Vec::new();
        let n = ino.size.div_ceil(bsize);
        for k in 0..n.min(12) {
            let a = ino.db[k as usize];
            let take = bsize.min(ino.size - k * bsize) as usize;
            if a == 0 || a >= size {
                out.extend(vec![0u8; take]);
            } else {
                out.extend_from_slice(fr(a, take));
            }
        }
        if n > 12 {
            // directories past the direct blocks: single indirect only here
            let a = ino.ib[0];
            if a != 0 && a < size {
                let data = fr(a, bsize as usize);
                let v = V { d: data, be };
                for k in 12..n.min(12 + nindir) {
                    let j = k - 12;
                    let p = if ufs2 {
                        v.u64((j * 8) as usize)
                    } else {
                        v.u32((j * 4) as usize) as u64
                    };
                    let take = bsize.min(ino.size - k * bsize) as usize;
                    if p == 0 || p >= size {
                        out.extend(vec![0u8; take]);
                    } else {
                        out.extend_from_slice(fr(p, take));
                    }
                }
            }
        }
        out
    };
    let dirs: Vec<u64> = inodes
        .iter()
        .filter(|(_, i)| i.mode & 0o170000 == 0o040000)
        .map(|(k, _)| *k)
        .collect();
    for &d in &dirs {
        rep.dirs += 1;
        let data = read_file(&inodes[&d]);
        let mut entryno = 0;
        for (ci, chunk) in data.chunks(512).enumerate() {
            let v = V { d: chunk, be };
            let mut p = 0usize;
            while p < chunk.len() {
                let eino = v.u32(p) as u64;
                let reclen = v.u16(p + 4) as usize;
                // 4.2BSD inode format (NetBSD 1.x): d_namlen is 16 bits and
                // there is no d_type.
                let (dtype_raw, namlen) = if old_dirfmt {
                    (None, v.u16(p + 6) as usize)
                } else {
                    (Some(chunk[p + 6]), chunk[p + 7] as usize)
                };
                if reclen < 8 || !reclen.is_multiple_of(4) || p + reclen > 512 {
                    rep.fatal
                        .push(format!("dir {d} chunk {ci}: bad record length"));
                    break;
                }
                if eino != 0 {
                    if (8 + namlen + 1).next_multiple_of(4) > reclen || namlen == 0 {
                        rep.fatal.push(format!("dir {d}: bad name length"));
                    }
                    let name = &chunk[p + 8..p + 8 + namlen];
                    if p + 8 + namlen < chunk.len() && chunk[p + 8 + namlen] != 0 {
                        rep.fatal.push(format!("dir {d}: name not terminated"));
                    }
                    match inodes.get(&eino) {
                        None => rep.fatal.push(format!(
                            "dir {d}: '{}' -> unallocated inode {eino}",
                            String::from_utf8_lossy(name)
                        )),
                        Some(t) => {
                            let want = match t.mode & 0o170000 {
                                0o010000 => 1,
                                0o020000 => 2,
                                0o040000 => 4,
                                0o060000 => 6,
                                0o100000 => 8,
                                0o120000 => 10,
                                0o140000 => 12,
                                _ => 0,
                            };
                            if dtype_raw.is_some_and(|t| t != want) {
                                rep.fatal.push(format!("dir {d}: bad type for {eino}"));
                            }
                            // ".." of a folder nobody reaches does not count
                            // (fsck_ffs reconnects or clears that folder).
                            if entryno != 1 {
                                *refs.entry(eino).or_default() += 1;
                            }
                            if entryno == 0 && (name != b"." || eino != d) {
                                rep.fatal.push(format!("dir {d}: first entry is not '.'"));
                            }
                            if entryno == 1 {
                                if name != b".." {
                                    rep.fatal.push(format!("dir {d}: second entry is not '..'"));
                                }
                                dotdot.insert(d, eino);
                            }
                            if entryno >= 2 && (name == b"." || name == b"..") {
                                rep.fatal.push(format!("dir {d}: extra dot entry"));
                            }
                            if entryno >= 2 {
                                children.entry(d).or_default().push(eino);
                                if t.mode & 0o170000 == 0o040000 {
                                    parent_of.entry(eino).or_default().push(d);
                                }
                            }
                        }
                    }
                    entryno += 1;
                } else if entryno < 2 && p == 0 && ci == 0 {
                    rep.fatal.push(format!("dir {d}: missing '.'"));
                    entryno += 1;
                }
                p += reclen;
            }
        }
    }
    // Reachability, link counts, parents.
    let mut seen = HashSet::new();
    let mut todo = vec![2u64];
    while let Some(d) = todo.pop() {
        if !seen.insert(d) {
            continue;
        }
        for &c in children.get(&d).into_iter().flatten() {
            if inodes
                .get(&c)
                .is_some_and(|i| i.mode & 0o170000 == 0o040000)
            {
                todo.push(c);
            } else {
                seen.insert(c);
            }
        }
    }
    for (&d, &p) in &dotdot {
        if seen.contains(&d) {
            *refs.entry(p).or_default() += 1;
        }
    }
    for (&ino, i) in &inodes {
        if ino < 2 {
            continue;
        }
        let mut r = refs.get(&ino).copied().unwrap_or(0);
        // fsck_ffs drops extra names of a folder before counting.
        let names = parent_of.get(&ino).map_or(0, |v| v.len()) as u32;
        if i.mode & 0o170000 == 0o040000 && names > 1 {
            r -= names - 1;
        }
        if r > u32::from(i.nlink) {
            rep.fatal
                .push(format!("inode {ino}: {r} names but link count {}", i.nlink));
        } else if r < u32::from(i.nlink) {
            rep.fixable
                .push(format!("inode {ino}: link count {} for {r} names", i.nlink));
        }
        if !seen.contains(&ino) {
            rep.fixable.push(format!("inode {ino} unreachable"));
        }
        if i.mode & 0o170000 == 0o040000 && ino != 2 {
            let ps = parent_of.get(&ino).cloned().unwrap_or_default();
            if ps.len() > 1 {
                rep.fixable
                    .push(format!("directory {ino} has {} names", ps.len()));
            }
            if ps.len() == 1 && dotdot.get(&ino) != Some(&ps[0]) {
                rep.fixable
                    .push(format!("directory {ino}: '..' is not its parent"));
            }
        } else if i.mode & 0o170000 != 0o040000 {
            rep.files += 1;
        }
    }
    // Bitmaps and counts (fsck_ffs pass 5).
    let mut tot = [0i64; 4];
    let csbuf = fr(csaddr, (ncg * 16) as usize).to_vec();
    let cs = V { d: &csbuf, be };
    for c in 0..ncg {
        let g = &groups[c as usize];
        let v = V { d: &g.raw, be };
        let base = fpg * c; // bitmaps are indexed from the group base
        let mut nbfree = 0i64;
        let mut nffree = 0i64;
        let mut frsum = [0i64; 8];
        let ncl = g.ndblk / frag;
        let mut clmap = vec![false; ncl as usize];
        let mut i = 0;
        while i < g.ndblk {
            let mut nfree = 0;
            for j in 0..frag {
                let f = i + j;
                let a = base + f;
                let inuse = f >= g.ndblk || used[a as usize];
                let marked_free = f < g.ndblk && bit(&g.raw, g.free, f);
                if inuse && marked_free && f < g.ndblk && a < size {
                    // already reported (fatal) for blocks of inodes
                    if !owner.contains_key(&a) {
                        rep.fatal.push(format!("metadata fragment {a} marked free"));
                    }
                }
                if !inuse && !marked_free {
                    rep.fixable.push(format!("fragment {a} leaked"));
                }
                if marked_free && !inuse {
                    nfree += 1;
                }
            }
            if nfree == frag {
                nbfree += 1;
                if ((i / frag) as usize) < clmap.len() {
                    clmap[(i / frag) as usize] = true;
                }
            } else if nfree > 0 {
                nffree += nfree as i64;
                let mut run = 0usize;
                for j in 0..=frag {
                    let f = i + j;
                    let fr_ = j < frag
                        && f < g.ndblk
                        && bit(&g.raw, g.free, f)
                        && !used[(base + f) as usize];
                    if fr_ {
                        run += 1;
                    } else {
                        if run > 0 {
                            frsum[run] += 1;
                        }
                        run = 0;
                    }
                }
            }
            i += frag;
        }
        let mut ndir = 0i64;
        let mut nifree = ipg as i64;
        for k in 0..ipg {
            let ino = c * ipg + k;
            let live = inodes.contains_key(&ino) || ino < 2;
            if live {
                nifree -= 1;
                if inodes
                    .get(&ino)
                    .is_some_and(|x| x.mode & 0o170000 == 0o040000)
                {
                    ndir += 1;
                }
            }
        }
        let want = [ndir, nbfree, nifree, nffree];
        let have: Vec<i64> = (0..4).map(|k| v.u32(24 + 4 * k) as i32 as i64).collect();
        let summ: Vec<i64> = (0..4)
            .map(|k| cs.u32((c * 16) as usize + 4 * k) as i32 as i64)
            .collect();
        if have != want {
            rep.fixable
                .push(format!("cg {c}: counts {have:?} should be {want:?}"));
        }
        if summ != want {
            rep.fixable
                .push(format!("summary of cg {c}: {summ:?} should be {want:?}"));
        }
        for (k, want) in frsum.iter().enumerate() {
            if v.u32(52 + 4 * k) as i64 != *want {
                rep.fixable.push(format!(
                    "cg {c}: frsum[{k}] {} should be {want}",
                    v.u32(52 + 4 * k)
                ));
            }
        }
        if contig > 0 {
            let clo = v.u32(108) as usize;
            let cso = v.u32(104) as usize;
            let mut sum = vec![0i64; contig + 1];
            let mut run = 0;
            for (k, &f) in clmap.iter().enumerate() {
                if bit(&g.raw, clo, k as u64) != f {
                    rep.fixable.push(format!("cg {c}: cluster map bit {k}"));
                    break;
                }
                if f {
                    run += 1;
                } else {
                    if run > 0 {
                        sum[run.min(contig)] += 1;
                    }
                    run = 0;
                }
            }
            if run > 0 {
                sum[run.min(contig)] += 1;
            }
            for (k, s) in sum.iter().enumerate().skip(1) {
                if v.u32(cso + 4 * k) as i64 != *s {
                    rep.fixable.push(format!("cg {c}: cluster sum[{k}]"));
                }
            }
        }
        for k in 0..4 {
            tot[k] += want[k];
        }
    }
    let stot: Vec<i64> = if ufs2 || sv.u32(860) == bsize as u32 {
        (0..4).map(|k| sv.u64(1008 + 8 * k) as i64).collect()
    } else {
        (0..4).map(|k| sv.u32(192 + 4 * k) as i32 as i64).collect()
    };
    if stot != tot.to_vec() {
        rep.fixable
            .push(format!("superblock totals {stot:?} should be {tot:?}"));
    }
    rep
}

/// Asserts the volume is exactly consistent (what `fsck_ffs -n` accepts).
pub fn assert_clean(img: &Path, when: &str) {
    let rep = check(&std::fs::read(img).unwrap());
    assert!(rep.clean(), "{when}: {:#?}", rep);
}

/// Asserts nothing worse than what `fsck_ffs -p` repairs silently.
pub fn assert_preen_ok(img: &Path, when: &str) -> Report {
    let rep = check(&std::fs::read(img).unwrap());
    assert!(rep.fatal.is_empty(), "{when}: {:#?}", rep.fatal);
    rep
}

/// `makefs -B be` leaves the cluster summary counts of each group in the
/// host's byte order inside a big-endian image (a quirk of the tool, not of
/// the format). A real big-endian system writes them big-endian, so the copy
/// used for writing is brought to that form first.
pub fn fix_makefs_be_cluster_sums(path: &Path) {
    let mut d = std::fs::read(path).unwrap();
    let sb = 65536usize;
    let be = |d: &[u8], o: usize| u32::from_be_bytes(d[o..o + 4].try_into().unwrap()) as usize;
    if be(&d, sb + 1372) != 0x19540119 {
        return;
    }
    let (ncg, fsize, cblkno, fpg, contig) = (
        be(&d, sb + 44),
        be(&d, sb + 52),
        be(&d, sb + 12),
        be(&d, sb + 188),
        be(&d, sb + 1316),
    );
    for c in 0..ncg {
        let cg = (c * fpg + cblkno) * fsize;
        let sum = cg + be(&d, cg + 104);
        for k in 1..=contig {
            let o = sum + 4 * k;
            let v = u32::from_le_bytes(d[o..o + 4].try_into().unwrap());
            d[o..o + 4].copy_from_slice(&v.to_be_bytes());
        }
    }
    std::fs::write(path, d).unwrap();
}

/// The NetBSD fsck_ffs: `RAWFS_NBSD_FSCK`, else the copy that
/// `tools/install_judges.sh makefs` installs.
pub fn nbsd_fsck() -> Option<std::ffi::OsString> {
    std::env::var_os("RAWFS_NBSD_FSCK").or_else(|| {
        let p = Path::new("/usr/local/bin/fsck_ffs_netbsd");
        p.exists().then(|| p.as_os_str().to_owned())
    })
}

/// NetBSD's fsck_ffs (env `RAWFS_NBSD_FSCK`, built by tools/judge_ufs42.sh)
/// as a second judge: it reads both byte orders and the 4.2BSD layout.
/// Skipped (failing under `RAWFS_REQUIRE_TOOLS`) when it is not around.
/// Returns `None` without the tool.
fn netbsd_fsck_run(img: &Path, fix: bool) -> Option<(bool, String)> {
    let Some(tool) = nbsd_fsck() else {
        assert!(
            std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(),
            "NetBSD fsck_ffs missing (RAWFS_NBSD_FSCK)"
        );
        return None;
    };
    let out = std::process::Command::new(tool)
        .args([if fix { "-y" } else { "-n" }, "-f"])
        .arg(img)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run fsck_ffs");
    let text = String::from_utf8_lossy(&out.stdout).to_string()
        + &String::from_utf8_lossy(&out.stderr);
    Some((out.status.success(), text))
}

/// makefs' big-endian UFS2 images carry cylinder-group sums NetBSD's fsck
/// rewrites; the starting point is made clean with it before the engine writes.
pub fn netbsd_fsck_salvage(img: &Path) {
    let _ = netbsd_fsck_run(img, true);
}

/// The volume must pass `fsck_ffs -n` (exit status 0).
pub fn netbsd_fsck_clean(img: &Path, when: &str) {
    let Some((ok, text)) = netbsd_fsck_run(img, false) else { return };
    assert!(ok, "{when}: NetBSD fsck_ffs\n{text}");
}
