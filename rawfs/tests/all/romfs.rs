//! RomFS: an image built in the test (no tool needed), the volumes genromfs
//! makes, and the refusals of a damaged one.

use crate::smallfs_util::{
    assert_read_only, blank, check_fixture, fixture, open_kind, probe, run, scratch, tool_missing, Img,
};

/// The sum of the 32-bit big-endian words of `b` (the checksum rule).
fn words(b: &[u8]) -> u32 {
    b.chunks(4).fold(0u32, |a, w| {
        let mut x = [0u8; 4];
        x[..w.len()].copy_from_slice(w);
        a.wrapping_add(u32::from_be_bytes(x))
    })
}

fn pad16(n: usize) -> usize {
    (n + 15) & !15
}

/// One file header with its data: (next|type, spec, size, name, data).
fn header(next: u32, ty: u32, spec: u32, name: &str, data: &[u8]) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(&(next | ty).to_be_bytes());
    h.extend_from_slice(&spec.to_be_bytes());
    h.extend_from_slice(&(data.len() as u32).to_be_bytes());
    h.extend_from_slice(&0u32.to_be_bytes());
    let mut nm = name.as_bytes().to_vec();
    nm.push(0);
    nm.resize(pad16(nm.len()), 0);
    h.extend_from_slice(&nm);
    let sum = words(&h);
    h[12..16].copy_from_slice(&0u32.wrapping_sub(sum).to_be_bytes());
    let mut d = data.to_vec();
    d.resize(pad16(d.len()), 0);
    h.extend_from_slice(&d);
    h
}

/// "-rom1fs-", a folder with a file, a symbolic link and a subfolder.
fn image() -> Vec<u8> {
    // volume name "Vol": the root header starts at 32
    let root_at = 32u32;
    let a_at = root_at + 32; // root: 16 + 16 bytes of name, no data
    let a = header(0, 2, 0, "a.txt", b"hello");
    let link_at = a_at + a.len() as u32;
    let link = header(0, 3, 0, "link", b"a.txt");
    let dir_at = link_at + link.len() as u32;
    let sub = header(0, 1, dir_at + 32, "sub", b"");
    let b_at = dir_at + sub.len() as u32;
    let b = header(0, 2, 0, "b.bin", &[7u8; 40]);
    let total = b_at + b.len() as u32;
    // chain the files of each folder through "next"
    let a = header(link_at, 2, 0, "a.txt", b"hello");
    let link = header(dir_at, 3, 0, "link", b"a.txt");
    let sub = header(0, 1, b_at, "sub", b"");
    let root = header(0, 1, a_at, ".", b"");
    let mut img = Vec::new();
    img.extend_from_slice(b"-rom1fs-");
    img.extend_from_slice(&total.to_be_bytes());
    img.extend_from_slice(&0u32.to_be_bytes());
    let mut name = b"Vol\0".to_vec();
    name.resize(16, 0);
    img.extend_from_slice(&name);
    assert_eq!(img.len() as u32, root_at);
    img.extend_from_slice(&root);
    img.extend_from_slice(&a);
    img.extend_from_slice(&link);
    img.extend_from_slice(&sub);
    img.extend_from_slice(&b);
    assert_eq!(img.len() as u32, total);
    let cover = img.len().min(512);
    let sum = words(&img[..cover]);
    img[12..16].copy_from_slice(&0u32.wrapping_sub(sum).to_be_bytes());
    img
}

fn write_image(name: &str, bytes: &[u8]) -> Img {
    let p = scratch(name);
    std::fs::write(&p, bytes).unwrap();
    Img(p)
}

#[test]
fn a_built_image_is_found_by_the_probe_and_reads_back() {
    let img = write_image("romfs-built", &image());
    assert_eq!(probe(&img.0).as_deref(), Some("romfs"));
    let mut fs = open_kind("romfs", &img.0);
    assert_eq!(fs.kind_name(), "romfs");
    assert_eq!(fs.info().kind, "romfs");
    assert_eq!(fs.info().label, "Vol");
    let names: Vec<String> = fs.list("/").unwrap().into_iter().map(|e| e.name).collect();
    assert!(names.iter().any(|n| n == "a.txt") && names.iter().any(|n| n == "sub"), "{names:?}");
    assert_eq!(fs.read_file_all("/a.txt", 1 << 20).unwrap(), b"hello");
    assert!(fs.lookup("/link").unwrap().is_symlink);
    assert_eq!(fs.read_file_all("/link", 1 << 20).unwrap(), b"a.txt");
    assert!(fs.lookup("/sub").unwrap().is_dir);
    assert_eq!(fs.read_file_all("/sub/b.bin", 1 << 20).unwrap(), vec![7u8; 40]);
    assert!(fs.lookup("/missing").is_err());
    assert_read_only(fs.as_mut());
}

#[test]
fn a_damaged_super_block_is_refused() {
    let mut bytes = image();
    bytes[40] ^= 0xff;
    let img = write_image("romfs-bad", &bytes);
    let src = rawfscore::disk::FileSource::open(img.0.to_str().unwrap()).unwrap();
    let r = rawfscore::fs_engine::open("romfs", Box::new(src), 0, false).unwrap();
    assert!(r.is_err(), "a bad checksum must be refused");
    // not a RomFS at all
    let empty = blank("romfs-blank", 1);
    assert_ne!(probe(&empty.0).as_deref(), Some("romfs"));
}

#[test]
fn a_genromfs_image_reads_back() {
    let dir = std::env::temp_dir().join(format!("rawfs-romfs-tree-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Docs/Sub")).unwrap();
    std::fs::write(dir.join("Docs/readme.txt"), vec![b'r'; 5000]).unwrap();
    std::fs::write(dir.join("Docs/Sub/deep.bin"), (0..123_456u32).map(|i| (i % 251) as u8).collect::<Vec<_>>()).unwrap();
    std::fs::write(dir.join("zero.bin"), b"").unwrap();
    let out = scratch("romfs-gen");
    let res = run("genromfs", &["-f", out.to_str().unwrap(), "-d", dir.to_str().unwrap(), "-V", "RomT"]);
    let img = Img(out);
    let _ = std::fs::remove_dir_all(&dir);
    match res {
        Some((true, _)) => {}
        Some((false, t)) => panic!("genromfs: {t}"),
        None => return tool_missing("genromfs"),
    }
    assert_eq!(probe(&img.0).as_deref(), Some("romfs"));
    let fs = open_kind("romfs", &img.0);
    assert_eq!(fs.info().label, "RomT");
    assert_eq!(fs.read_file_all("/Docs/readme.txt", 1 << 20).unwrap(), vec![b'r'; 5000]);
    let deep = fs.read_file_all("/Docs/Sub/deep.bin", 1 << 20).unwrap();
    assert_eq!(deep.len(), 123_456);
    assert!(deep.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));
    assert_eq!(fs.lookup("/zero.bin").unwrap().size, 0);
}

#[test]
fn the_genromfs_fixture_reads_back() {
    let Some(img) = fixture("romfs-a.img", "romfs-fix") else { return };
    let fs = open_kind("romfs", &img.0);
    let n = check_fixture(fs.as_ref(), "romfs-a", "genromfs volume");
    assert!(n >= 5, "{n} files");
}
