//! fs_romfs — RomFS ("-rom1fs-") engine, read-only.
//!
//! RomFS is the tiny read-only file system of Linux (`fs/romfs`), made by
//! `genromfs`. The volume starts with a super block: the magic `-rom1fs-`,
//! the image size, a checksum (the sum of the 32-bit big-endian words of the
//! first `min(512, size)` bytes must be zero) and the NUL-terminated volume
//! name, padded to 16 bytes. After it comes a chain of file headers, every
//! one 16-byte aligned: `next` (the offset of the next header of the same
//! folder; its low three bits are the type and bit 3 is the executable
//! mark), `spec` (the first entry of a folder, the target of a hard link,
//! or `major << 16 | minor` of a device), `size`, a checksum and the
//! NUL-terminated name padded to 16 bytes, then the data.
//!
//! The format keeps no owners, times or permission bits: like the kernel
//! driver this reports files as 0644 (0755 with the executable mark),
//! folders as 0644 (0755 marked), symbolic links as 0777, devices as 0600
//! and sockets and FIFOs as 0644, owned by root. The format cannot be
//! written to (the image is built whole by `genromfs`), so the engine never
//! writes.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::disk::DiskSource;
use crate::fs_core::{Entry, FileSystem, FsError, FsInfo, Result, split_path};
use crate::fs_engine::{Engine, PropCaps, WriteBlock};

/// The first eight bytes of the volume.
pub const MAGIC: &[u8; 8] = b"-rom1fs-";
/// Size and alignment of a file header.
const HDR: u64 = 16;
/// Longest name the format allows (`ROMFS_MAXFN`).
const MAX_NAME: usize = 128;
/// The kernel reports 1 KiB blocks.
const BLOCK: u64 = 1024;
/// Hard links followed before the chain is called a loop.
const MAX_LINK_HOPS: usize = 64;
/// Longest symbolic link target read.
const MAX_LINK_BYTES: u64 = 64 * 1024;

const T_HRD: u32 = 0;
const T_DIR: u32 = 1;
const T_REG: u32 = 2;
const T_SYM: u32 = 3;
const T_BLK: u32 = 4;
const T_CHR: u32 = 5;
const T_SCK: u32 = 6;
const T_FIF: u32 = 7;
const EXEC: u32 = 8;

/// Opens the RomFS volume at `base`.
pub fn open(src: Box<dyn DiskSource>, base: u64, _writable: bool) -> Result<Box<dyn Engine>> {
    Ok(Box::new(RomFs::open(src, base)?))
}

/// Whether a RomFS super block starts at `base` (the probe).
pub fn is_romfs(src: &dyn DiskSource, base: u64) -> bool {
    let mut m = [0u8; 8];
    crate::disk::read_exact_at(src, base, &mut m).is_ok() && &m == MAGIC
}

fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// The sum of the big-endian 32-bit words of `data` (a trailing partial
/// word is not counted, as in the kernel).
pub fn checksum(data: &[u8]) -> u32 {
    data.chunks_exact(4).fold(0u32, |s, w| s.wrapping_add(u32::from_be_bytes([w[0], w[1], w[2], w[3]])))
}

/// One file header, with the name that follows it.
#[derive(Clone, Debug)]
struct Hdr {
    /// Offset of the header from the start of the volume.
    pos: u64,
    next: u32,
    spec: u32,
    size: u32,
    name: Vec<u8>,
    /// Offset of the data (after the header and its padded name).
    data: u64,
}

impl Hdr {
    fn ty(&self) -> u32 {
        self.next & 7
    }
    fn exec(&self) -> bool {
        self.next & EXEC != 0
    }
}

/// What a name resolves to once hard links are followed.
#[derive(Clone, Debug)]
struct Node {
    hdr: Hdr,
}

/// An open RomFS volume.
pub struct RomFs {
    src: Box<dyn DiskSource>,
    base: u64,
    /// The image size the super block declares.
    size: u64,
    label: String,
    root: u64,
    /// File headers whose checksum did not add up (the kernel does not check
    /// them; the count is shown as a warning).
    bad_headers: AtomicU64,
}

impl RomFs {
    /// Opens the volume at `base`.
    pub fn open(src: Box<dyn DiskSource>, base: u64) -> Result<RomFs> {
        let mut sb = [0u8; 512];
        // A volume smaller than 512 bytes still has a header: read what is there.
        let got = read_upto(&*src, base, &mut sb)?;
        if got < HDR as usize || &sb[..8] != MAGIC {
            return Err(FsError::BadImage("romfs: no -rom1fs- signature".into()));
        }
        let size = u64::from(be32(&sb, 8));
        if size < HDR {
            return Err(FsError::BadImage("romfs: the declared size is smaller than a header".into()));
        }
        let covered = size.min(512) as usize;
        if covered > got {
            return Err(FsError::BadImage("romfs: the volume ends early".into()));
        }
        if checksum(&sb[..covered]) != 0 {
            return Err(FsError::BadImage("romfs: the super block checksum does not match".into()));
        }
        // The volume name: NUL-terminated, at most ROMFS_MAXFN bytes, inside
        // the bytes read.
        let name_area = &sb[16..got.min(16 + MAX_NAME)];
        let nlen = name_area.iter().position(|&c| c == 0).unwrap_or(name_area.len());
        let label = String::from_utf8_lossy(&name_area[..nlen]).into_owned();
        let root = (HDR + nlen as u64 + 1 + (HDR - 1)) & !(HDR - 1);
        let fs = RomFs { src, base, size, label, root, bad_headers: AtomicU64::new(0) };
        // The root must be a readable folder.
        let r = fs.node_at(root)?;
        if r.hdr.ty() != T_DIR {
            return Err(FsError::Corrupt("romfs: the root header is not a folder".into()));
        }
        Ok(fs)
    }

    fn read(&self, pos: u64, buf: &mut [u8]) -> Result<()> {
        let end = pos.checked_add(buf.len() as u64).ok_or_else(|| FsError::Corrupt("romfs: offset overflow".into()))?;
        if end > self.size {
            return Err(FsError::Corrupt("romfs: a read goes past the end of the image".into()));
        }
        crate::disk::read_exact_at(&*self.src, self.base + pos, buf).map_err(|e| {
            crate::fs_core::eof_or(e, || FsError::BadImage("romfs: the volume ends early".into()))
        })
    }

    /// The header at `pos` and its name.
    fn header(&self, pos: u64) -> Result<Hdr> {
        if pos % HDR != 0 || pos < HDR || pos.checked_add(HDR).is_none_or(|e| e > self.size) {
            return Err(FsError::Corrupt(format!("romfs: a file header offset ({pos}) is outside the image")));
        }
        let mut h = [0u8; HDR as usize];
        self.read(pos, &mut h)?;
        // The name: up to the NUL, at most MAX_NAME bytes, never past the image.
        let room = (self.size - pos - HDR).min(MAX_NAME as u64) as usize;
        let mut nb = vec![0u8; room];
        self.read(pos + HDR, &mut nb)?;
        let nlen = nb.iter().position(|&c| c == 0).unwrap_or(nb.len());
        nb.truncate(nlen);
        let meta = (HDR + nlen as u64 + 1 + (HDR - 1)) & !(HDR - 1);
        let hdr = Hdr {
            pos,
            next: be32(&h, 0),
            spec: be32(&h, 4),
            size: be32(&h, 8),
            name: nb,
            data: pos + meta,
        };
        self.check_header_sum(&hdr, meta);
        Ok(hdr)
    }

    /// Counts a header whose words (the header and its padded name) do not
    /// sum to zero.
    fn check_header_sum(&self, h: &Hdr, meta: u64) {
        let len = meta.min(self.size.saturating_sub(h.pos)) as usize;
        let mut b = vec![0u8; len];
        if self.read(h.pos, &mut b).is_ok() && checksum(&b) != 0 {
            self.bad_headers.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The header at `pos` with hard links followed to the real file.
    fn node_at(&self, pos: u64) -> Result<Node> {
        let mut at = pos;
        for _ in 0..MAX_LINK_HOPS {
            let h = self.header(at)?;
            if h.ty() != T_HRD {
                return Ok(Node { hdr: h });
            }
            at = u64::from(h.spec) & !(HDR - 1);
        }
        Err(FsError::Corrupt("romfs: a chain of hard links does not end".into()))
    }

    /// The children of the folder `dir` as (own header, resolved node).
    fn children(&self, dir: &Node) -> Result<Vec<(Hdr, Node)>> {
        let mut out = Vec::new();
        let mut at = u64::from(dir.hdr.spec) & !(HDR - 1);
        let limit = self.size / HDR + 1;
        let mut seen = 0u64;
        while at != 0 && at < self.size {
            seen += 1;
            if seen > limit {
                return Err(FsError::Corrupt("romfs: the entries of a folder form a loop".into()));
            }
            let h = self.header(at)?;
            let next = u64::from(h.next) & !(HDR - 1);
            let node = if h.ty() == T_HRD { self.node_at(at)? } else { Node { hdr: h.clone() } };
            out.push((h, node));
            at = next;
        }
        Ok(out)
    }

    fn resolve(&self, path: &str) -> Result<Node> {
        let comps = split_path(path)?;
        let mut cur = self.node_at(self.root)?;
        for (i, c) in comps.iter().enumerate() {
            if cur.hdr.ty() != T_DIR {
                return Err(FsError::NotADirectory(comps[..i].join("/")));
            }
            let mut found = None;
            for (h, n) in self.children(&cur)? {
                if h.name == c.as_bytes() {
                    found = Some(n);
                    break;
                }
            }
            cur = found.ok_or_else(|| FsError::NotFound(path.to_string()))?;
        }
        Ok(cur)
    }

    fn mode_of(h: &Hdr) -> u32 {
        let x = if h.exec() { 0o111 } else { 0 };
        match h.ty() {
            T_DIR => 0o040000 | 0o644 | x,
            T_REG => 0o100000 | 0o644 | x,
            T_SYM => 0o120000 | 0o777,
            T_BLK => 0o060000 | 0o600,
            T_CHR => 0o020000 | 0o600,
            T_SCK => 0o140000 | 0o644,
            T_FIF => 0o010000 | 0o644,
            _ => 0,
        }
    }

    fn entry(&self, name: &[u8], n: &Node) -> Entry {
        let h = &n.hdr;
        let t = h.ty();
        Entry {
            name: String::from_utf8_lossy(name).into_owned(),
            inode: h.pos as u32,
            is_dir: t == T_DIR,
            is_symlink: t == T_SYM,
            size: if t == T_REG || t == T_SYM { u64::from(h.size) } else { 0 },
            mode: Self::mode_of(h),
            marks: 0,
        }
    }

    /// The (major, minor) of a block or character device, `None` for any
    /// other kind of entry.
    pub fn device_numbers(&self, path: &str) -> Result<Option<(u32, u32)>> {
        let n = self.resolve(path)?;
        Ok(match n.hdr.ty() {
            T_BLK | T_CHR => Some((n.hdr.spec >> 16, n.hdr.spec & 0xffff)),
            _ => None,
        })
    }

    fn file_node(&self, path: &str) -> Result<Node> {
        let n = self.resolve(path)?;
        match n.hdr.ty() {
            T_DIR => Err(FsError::NotAFile(format!("{path} is a directory"))),
            T_SYM => Err(FsError::NotAFile("path is a symbolic link; read the target directly".into())),
            _ => Ok(n),
        }
    }

    /// Checks that the data of a regular file lies inside the image.
    fn data_range(&self, h: &Hdr, len: u64) -> Result<()> {
        match h.data.checked_add(len) {
            Some(e) if e <= self.size => Ok(()),
            _ => Err(FsError::Corrupt("romfs: file data goes past the end of the image".into())),
        }
    }
}

/// Reads what is there, up to `buf.len()` bytes; returns how many.
fn read_upto(src: &dyn DiskSource, off: u64, buf: &mut [u8]) -> Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        let n = src.read_at(off + done as u64, &mut buf[done..])?;
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

impl FileSystem for RomFs {
    fn info(&self) -> FsInfo {
        let bad = self.bad_headers.load(Ordering::Relaxed);
        let mut warnings = Vec::new();
        if bad > 0 {
            warnings.push(format!("romfs: {bad} file header(s) read have a bad checksum"));
        }
        FsInfo {
            kind: "romfs".into(),
            label: self.label.clone(),
            uuid: String::new(),
            block_size: BLOCK,
            block_count: self.size.div_ceil(BLOCK),
            free_blocks: 0,
            free_inodes: 0,
            features: vec!["read-only format".into()],
            unknown_features: Vec::new(),
            needs_journal_recovery: false,
            warnings,
        }
    }

    fn lookup(&self, path: &str) -> Result<Entry> {
        let n = self.resolve(path)?;
        let name = if split_path(path)?.is_empty() {
            Vec::new()
        } else {
            // The name the path ends with (a hard link keeps its own name).
            split_path(path)?.pop().unwrap_or_default().into_bytes()
        };
        Ok(self.entry(&name, &n))
    }

    fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let n = self.resolve(path)?;
        if n.hdr.ty() != T_DIR {
            return Err(FsError::NotADirectory(path.into()));
        }
        let mut out = Vec::new();
        for (h, node) in self.children(&n)? {
            if h.name == b"." || h.name == b".." {
                continue;
            }
            out.push(self.entry(&h.name, &node));
        }
        Ok(out)
    }

    fn read_file(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let n = self.file_node(path)?;
        if n.hdr.ty() != T_REG {
            return Ok(0);
        }
        let size = u64::from(n.hdr.size);
        self.data_range(&n.hdr, size)?;
        if offset >= size {
            return Ok(0);
        }
        let take = (buf.len() as u64).min(size - offset) as usize;
        self.read(n.hdr.data + offset, &mut buf[..take])?;
        Ok(take)
    }

    fn read_file_all(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let n = self.resolve(path)?;
        match n.hdr.ty() {
            T_DIR => return Err(FsError::NotAFile(format!("{path} is a directory"))),
            T_SYM => {
                let len = u64::from(n.hdr.size);
                if len > MAX_LINK_BYTES {
                    return Err(FsError::Corrupt("romfs: symbolic link too long".into()));
                }
                self.data_range(&n.hdr, len)?;
                let mut v = vec![0u8; len as usize];
                self.read(n.hdr.data, &mut v)?;
                return Ok(v);
            }
            T_REG => {}
            _ => return Ok(Vec::new()),
        }
        let size = u64::from(n.hdr.size);
        if size > limit {
            return Err(FsError::Unsupported(format!("file is larger than the {limit} byte limit")));
        }
        self.data_range(&n.hdr, size)?;
        let mut v = vec![0u8; size as usize];
        self.read(n.hdr.data, &mut v)?;
        Ok(v)
    }
}

impl Engine for RomFs {
    fn kind_name(&self) -> &'static str {
        "romfs"
    }

    fn write_blockers(&self) -> Vec<WriteBlock> {
        vec![WriteBlock::general("romfs: the format is read-only (an image is built whole by genromfs)")]
    }

    fn property_caps(&self) -> PropCaps {
        // No owners, no marks, no attributes; the modes are the fixed ones
        // the kernel driver shows.
        PropCaps { modes: false, owner: false, immutable: false, append: false, xattrs: false }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    struct Mem(Vec<u8>);

    impl DiskSource for Mem {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            let at = (offset as usize).min(self.0.len());
            let n = buf.len().min(self.0.len() - at);
            buf[..n].copy_from_slice(&self.0[at..at + n]);
            Ok(n)
        }
        fn size(&self) -> io::Result<u64> {
            Ok(self.0.len() as u64)
        }
    }

    /// Where an entry's `spec` points.
    #[derive(Clone, Copy)]
    enum Spec {
        Raw(u32),
        Entry(usize),
    }

    struct E {
        name: &'static str,
        /// Type bits, plus 8 for the executable mark.
        ty: u32,
        spec: Spec,
        /// The entry that follows in the same folder.
        next: Option<usize>,
        data: &'static [u8],
    }

    fn pad16(n: usize) -> usize {
        n.div_ceil(16) * 16
    }

    /// Builds an image from entries laid out one after another; returns the
    /// image and the offset of every entry.
    fn image(volume: &str, list: &[E]) -> (Vec<u8>, Vec<u32>) {
        let first = pad16(16 + volume.len() + 1);
        let mut offs = Vec::new();
        let mut at = first;
        for e in list {
            offs.push(at as u32);
            at += pad16(16 + e.name.len() + 1) + pad16(e.data.len());
        }
        let mut img = Vec::new();
        img.extend(MAGIC);
        img.extend((at as u32).to_be_bytes());
        img.extend(0u32.to_be_bytes());
        img.extend(volume.as_bytes());
        img.push(0);
        img.resize(first, 0);
        for e in list {
            let next = e.next.map_or(0, |i| offs[i]) | e.ty;
            let spec = match e.spec {
                Spec::Raw(v) => v,
                Spec::Entry(i) => offs[i],
            };
            let mut h = Vec::new();
            h.extend(next.to_be_bytes());
            h.extend(spec.to_be_bytes());
            h.extend((e.data.len() as u32).to_be_bytes());
            h.extend(0u32.to_be_bytes());
            h.extend(e.name.as_bytes());
            h.push(0);
            h.resize(pad16(16 + e.name.len() + 1), 0);
            let sum = checksum(&h);
            h[12..16].copy_from_slice(&0u32.wrapping_sub(sum).to_be_bytes());
            img.extend(h);
            img.extend(e.data);
            img.resize(pad16(img.len()), 0);
        }
        let covered = img.len().min(512);
        let sum = checksum(&img[..covered]);
        img[12..16].copy_from_slice(&0u32.wrapping_sub(sum).to_be_bytes());
        (img, offs)
    }

    fn tree() -> (Vec<u8>, Vec<u32>) {
        let raw = |v: u32| Spec::Raw(v);
        let list = [
            E { name: ".", ty: T_DIR | EXEC, spec: Spec::Entry(1), next: None, data: b"" },
            E { name: ".", ty: T_HRD, spec: Spec::Entry(0), next: Some(2), data: b"" },
            E { name: "..", ty: T_HRD, spec: Spec::Entry(0), next: Some(3), data: b"" },
            E { name: "hello.txt", ty: T_REG, spec: raw(0), next: Some(4), data: b"hello romfs\n" },
            E { name: "bin", ty: T_DIR | EXEC, spec: Spec::Entry(5), next: Some(7), data: b"" },
            E { name: ".", ty: T_HRD, spec: Spec::Entry(4), next: Some(6), data: b"" },
            E { name: "..", ty: T_HRD, spec: Spec::Entry(0), next: None, data: b"" },
            E { name: "link", ty: T_HRD, spec: Spec::Entry(3), next: Some(8), data: b"" },
            E { name: "sym", ty: T_SYM, spec: raw(0), next: Some(9), data: b"hello" },
            E { name: "tty", ty: T_CHR, spec: raw((4 << 16) | 64), next: Some(10), data: b"" },
            E { name: "prog", ty: T_REG | EXEC, spec: raw(0), next: None, data: b"abc" },
        ];
        image("T", &list)
    }

    #[test]
    fn reads_a_small_image() {
        let (img, _) = tree();
        let fs = RomFs::open(Box::new(Mem(img)), 0).unwrap();
        assert_eq!(fs.info().label, "T");
        let l = fs.list("/").unwrap();
        let names: Vec<_> = l.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["hello.txt", "bin", "link", "sym", "tty", "prog"]);
        let hello = fs.lookup("/hello.txt").unwrap();
        assert_eq!(hello.mode, 0o100644);
        assert_eq!(hello.size, 12);
        // the hard link shows the target's attributes and data
        assert_eq!(fs.lookup("/link").unwrap().size, 12);
        assert_eq!(fs.read_file_all("/link", 100).unwrap(), b"hello romfs\n");
        assert_eq!(fs.lookup("/bin").unwrap().mode, 0o040755);
        assert_eq!(fs.lookup("/prog").unwrap().mode, 0o100755);
        assert_eq!(fs.lookup("/sym").unwrap().mode, 0o120777);
        assert_eq!(fs.read_file_all("/sym", 100).unwrap(), b"hello");
        assert_eq!(fs.lookup("/tty").unwrap().mode, 0o020600);
        assert_eq!(fs.device_numbers("/tty").unwrap(), Some((4, 64)));
        assert_eq!(fs.device_numbers("/prog").unwrap(), None);
        let mut b = [0u8; 4];
        assert_eq!(fs.read_file("/hello.txt", 6, &mut b).unwrap(), 4);
        assert_eq!(&b, b"roms");
        assert!(fs.list("/bin").unwrap().is_empty());
        assert!(fs.info().warnings.is_empty());
        assert!(fs.write_blockers().len() == 1 && !fs.writable());
    }

    #[test]
    fn the_super_block_checksum_is_checked() {
        let (mut img, _) = tree();
        img[20] ^= 1;
        assert!(RomFs::open(Box::new(Mem(img)), 0).is_err());
        let (mut img, _) = tree();
        img[0] = b'x';
        assert!(RomFs::open(Box::new(Mem(img)), 0).is_err());
    }

    #[test]
    fn a_bad_file_header_checksum_is_counted() {
        let (mut img, offs) = tree();
        img[offs[3] as usize + 13] ^= 0x40;
        let fs = RomFs::open(Box::new(Mem(img)), 0).unwrap();
        fs.read_file_all("/hello.txt", 100).unwrap();
        assert!(!fs.info().warnings.is_empty());
    }

    #[test]
    fn a_hard_link_loop_ends() {
        let (mut img, offs) = tree();
        let at = offs[7] as usize;
        img[at + 4..at + 8].copy_from_slice(&offs[7].to_be_bytes());
        let fs = RomFs::open(Box::new(Mem(img)), 0).unwrap();
        assert!(fs.lookup("/link").is_err());
    }

    #[test]
    fn a_file_longer_than_the_image_is_refused() {
        let (mut img, offs) = tree();
        let at = offs[3] as usize;
        img[at + 8..at + 12].copy_from_slice(&0x7fff_0000u32.to_be_bytes());
        let fs = RomFs::open(Box::new(Mem(img)), 0).unwrap();
        assert!(fs.read_file_all("/hello.txt", u64::MAX).is_err());
        let mut b = [0u8; 8];
        assert!(fs.read_file("/hello.txt", 0, &mut b).is_err());
    }
}
