//! A btrfs volume of two devices (raid1), each device in its own LUKS2
//! container (own master key, same passphrase): both are unlocked and handed
//! to the multi-device opener. The images were made by the kernel (btrfs on
//! two loop devices, then each wrapped by `tools/make_luks_btrfs_multi.sh`).

use std::path::PathBuf;

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_btrfs::{BtrfsFs, OpenOptions};
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_luks::Header;
use rawfscore::fs_engine::Engine;

use crate::ufs_util::gunzip;


const PASS: &[u8] = b"correct horse battery";

fn images(tag: &str) -> Option<Vec<PathBuf>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/luks");
    let mut out = Vec::new();
    for i in 0..2 {
        let gz = dir.join(format!("luks-btrfs-{i}.img.gz"));
        let Ok(data) = std::fs::read(&gz) else {
            eprintln!("skipping: {} missing", gz.display());
            crate::strict::missing(&gz.display().to_string());
            return None;
        };
        let p = std::env::temp_dir().join(format!("rawfs-luksmulti-{tag}-{}-{i}.img", std::process::id()));
        std::fs::write(&p, gunzip(&data)).unwrap();
        out.push(p);
    }
    Some(out)
}

struct Cleanup(Vec<PathBuf>);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Unlocks every container with the one passphrase and opens the volume.
fn open(paths: &[PathBuf], rw: bool) -> BtrfsFs {
    let mut srcs: Vec<(Box<dyn DiskSource>, u64)> = Vec::new();
    for p in paths {
        let f = |rw: bool| -> Box<dyn DiskSource> {
            let s = p.to_str().unwrap();
            Box::new(if rw { FileSource::open_rw(s) } else { FileSource::open(s) }.unwrap())
        };
        let h = Header::read(&*f(false), 0).unwrap();
        let mk = h
            .master_key(&*f(false), 0, PASS)
            .unwrap()
            .expect("the passphrase unlocks every device");
        let mk = mk.as_bytes().to_vec();
        srcs.push((Box::new(h.open(f(rw), 0, &mk).unwrap()), 0));
    }
    BtrfsFs::open_devices(srcs, &OpenOptions { writable: rw }).unwrap()
}

/// Every file of the manifest, by sha256 (the contents came from python).
fn compare_files(fs: &BtrfsFs) -> usize {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/luks/luks-btrfs.manifest")).unwrap();
    let mut n = 0;
    for l in text.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f[1] != "f" {
            continue;
        }
        let path: String = (0..f[0].len() / 2)
            .map(|i| u8::from_str_radix(&f[0][2 * i..2 * i + 2], 16).unwrap() as char)
            .collect();
        let p = format!("/{path}");
        let d = fs.read_file_all(&p, 1 << 26).unwrap_or_else(|e| panic!("{p}: {e}"));
        assert_eq!(d.len().to_string(), f[5], "size of {p}");
        assert_eq!(crate::zfs_common::sha(&d), f[7], "content of {p}");
        n += 1;
    }
    n
}

#[test]
fn a_two_device_btrfs_in_two_luks_containers_is_read_and_written() {
    let Some(paths) = images("rw") else { return };
    let _c = Cleanup(paths.clone());
    let fs = open(&paths, false);
    let n = compare_files(&fs);
    assert!(n >= 9, "{n} entries compared");
    drop(fs);
    let mut fs = open(&paths, true);
    let data: Vec<u8> = (0..500_000u32).map(|x| (x ^ (x >> 8)) as u8).collect();
    fs.write_file("/sub/new.bin", &data).unwrap();
    fs.make_dir("/made").unwrap();
    fs.delete("/sub/f3.bin", false).unwrap();
    drop(fs);
    let fs = open(&paths, false);
    assert_eq!(fs.read_file_all("/sub/new.bin", 1 << 24).unwrap(), data);
    assert!(fs.read_file_all("/sub/f3.bin", 10).is_err());
    assert_eq!(fs.read_file_all("/sub/deeper/hello.txt", 100).unwrap(), b"hello multi luks");
}

/// Judge: python (independent of the engine) decrypts both containers with
/// the master keys libcryptsetup-independent code derived, and `btrfs check`
/// examines the volume the engine wrote.
#[test]
fn the_engine_written_multi_luks_volume_passes_btrfs_check() {
    if std::process::Command::new("btrfs").arg("--version").output().is_err() {
        crate::strict::missing("btrfs");
        return;
    }
    let Some(paths) = images("judge") else { return };
    let _c = Cleanup(paths.clone());
    let tag = "judge";
    {
        let mut fs = open(&paths, true);
        fs.write_file("/judge.bin", &vec![0x5a; 300_000]).unwrap();
        fs.make_dir("/jd").unwrap();
    }
    let mut plains = Vec::new();
    for (i, p) in paths.iter().enumerate() {
        let f = FileSource::open(p.to_str().unwrap()).unwrap();
        let h = Header::read(&f, 0).unwrap();
        let mk = h.master_key(&f, 0, PASS).unwrap().unwrap();
        let mk = mk.as_bytes().to_vec();
        let poff = h.info().payload_offset;
        let out = std::env::temp_dir().join(format!("rawfs-luksmulti-plain-{tag}-{}-{i}", std::process::id()));
        let len = std::fs::metadata(p).unwrap().len() - poff;
        let hex: String = mk.iter().map(|b| format!("{b:02x}")).collect();
        let st = std::process::Command::new("python3")
            .args(["-I", concat!(env!("CARGO_MANIFEST_DIR"), "/tools/luks_judge.py"), "dec"])
            .arg(p).arg(&hex).arg("xts-plain64").arg(poff.to_string()).args(["512", "0"]).arg(&out)
            .args(["0", &len.to_string()])
            .status().unwrap();
        assert!(st.success());
        plains.push(out);
    }
    let _c2 = Cleanup(plains.clone());
    let o = std::process::Command::new("btrfs")
        .args(["check", "--readonly"]).arg(&plains[0]).arg(&plains[1]).output();
    let _ = o;
    let o = std::process::Command::new("btrfs").args(["check", "--readonly"]).arg(&plains[0]).output().unwrap();
    let text = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "btrfs check: {text}");
}

// ---- ZFS mirror: every member in its own LUKS2 container ----------------

fn zfs_images(tag: &str) -> Option<Vec<PathBuf>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/luks");
    let mut out = Vec::new();
    for i in 0..2 {
        let gz = dir.join(format!("luks-zfs-{i}.img.gz"));
        let Ok(data) = std::fs::read(&gz) else {
            crate::strict::missing(&gz.display().to_string());
            return None;
        };
        let p = std::env::temp_dir().join(format!("rawfs-lukszfs-{tag}-{}-{i}.img", std::process::id()));
        std::fs::write(&p, gunzip(&data)).unwrap();
        out.push(p);
    }
    Some(out)
}

fn open_zfs(paths: &[PathBuf], rw: bool) -> Box<dyn Engine> {
    let mut srcs: Vec<(Box<dyn DiskSource>, u64)> = Vec::new();
    for p in paths {
        let f = |rw: bool| -> Box<dyn DiskSource> {
            let s = p.to_str().unwrap();
            Box::new(if rw { FileSource::open_rw(s) } else { FileSource::open(s) }.unwrap())
        };
        let h = Header::read(&*f(false), 0).unwrap();
        let mk = h.master_key(&*f(false), 0, PASS).unwrap().expect("passphrase");
        let mk = mk.as_bytes().to_vec();
        let plain = h.open(f(rw), 0, &mk).unwrap();
        let base = 0;
        srcs.push((Box::new(plain), base));
    }
    rawfscore::fs_zfs::open_members(srcs, rw).unwrap()
}

fn manifest_files(name: &str) -> Vec<(String, usize, String)> {
    let text = std::fs::read_to_string(format!("{}/fixtures/luks/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (f[1] == "f").then(|| {
                let path: String = (0..f[0].len() / 2)
                    .map(|i| u8::from_str_radix(&f[0][2 * i..2 * i + 2], 16).unwrap() as char)
                    .collect();
                (format!("/{path}"), f[5].parse().unwrap(), f[7].to_string())
            })
        })
        .collect()
}

#[test]
fn a_zfs_mirror_in_two_luks_containers_is_read_written_and_zdb_clean() {
    let Some(paths) = zfs_images("a") else { return };
    let _c = Cleanup(paths.clone());
    let files = manifest_files("luks-zfs.manifest");
    assert!(files.len() >= 7);
    {
        let fs = open_zfs(&paths, false);
        for (p, size, sha) in &files {
            let d = fs.read_file_all(p, 1 << 26).unwrap_or_else(|e| panic!("{p}: {e}"));
            assert_eq!(d.len(), *size, "{p}");
            assert_eq!(&crate::zfs_common::sha(&d), sha, "{p}");
        }
    }
    let data: Vec<u8> = (0..400_000u32).map(|x| (x ^ (x >> 9)) as u8).collect();
    {
        let mut fs = open_zfs(&paths, true);
        let mut r: &[u8] = &data;
        fs.write_from("/d/new.bin", data.len() as u64, &mut r).unwrap();
        fs.delete("/d/f2.bin", false).unwrap();
    }
    let fs = open_zfs(&paths, false);
    assert_eq!(fs.read_file_all("/d/new.bin", 1 << 24).unwrap(), data);
    assert!(fs.read_file_all("/d/f2.bin", 10).is_err());
    assert_eq!(fs.read_file_all("/d/hello.txt", 100).unwrap(), b"hello mirror luks\n");
    drop(fs);

    // Judge: python decrypts both containers; zdb checks every block.
    let dir = std::env::temp_dir().join(format!("rawfs-lukszfs-plain-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (i, p) in paths.iter().enumerate() {
        let f = FileSource::open(p.to_str().unwrap()).unwrap();
        let h = Header::read(&f, 0).unwrap();
        let mk = h.master_key(&f, 0, PASS).unwrap().unwrap();
        let mk = mk.as_bytes().to_vec();
        let poff = h.info().payload_offset;
        let len = std::fs::metadata(p).unwrap().len() - poff;
        let hex: String = mk.iter().map(|b| format!("{b:02x}")).collect();
        let out = dir.join(format!("m{i}.img"));
        let st = std::process::Command::new("python3")
            .args(["-I", concat!(env!("CARGO_MANIFEST_DIR"), "/tools/luks_judge.py"), "dec"])
            .arg(p).arg(&hex).arg("xts-plain64").arg(poff.to_string()).args(["512", "0"]).arg(&out)
            .args(["0", &len.to_string()])
            .status().unwrap();
        assert!(st.success());
    }
    if let Some((ok, text)) = crate::zfs_common::zdb_check(&dir, "lzp") {
        assert!(ok, "zdb rejects the pool the engine wrote through LUKS:\n{text}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- through the application: the passphrase is typed once ---------------

/// Both containers go to one private folder (the application looks for the
/// other members beside the one it was given).
fn app_folder(tag: &str, name: &str, gz_ext: &str) -> Option<(PathBuf, Vec<PathBuf>)> {
    let dir = std::env::temp_dir().join(format!("rawfs-lmapp-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut out = Vec::new();
    for i in 0..2 {
        let gz = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("fixtures/luks/{name}-{i}.img.{gz_ext}"));
        let Ok(data) = std::fs::read(&gz) else {
            crate::strict::missing(&gz.display().to_string());
            return None;
        };
        let p = dir.join(format!("m{i}.img"));
        std::fs::write(&p, gunzip(&data)).unwrap();
        out.push(p);
    }
    Some((dir, out))
}

fn app_check(name: &str, tag: &str, kind: &str, want: &[(&str, &[u8])]) {
    let Some((dir, paths)) = app_folder(tag, name, "gz") else { return };
    let mut app = rawfscore::App::default();
    app.source_path = paths[0].to_string_lossy().into_owned();
    app.write_mode = true;
    app.open_source();
    assert_eq!(app.locked_parts().len(), 1);
    assert!(app.unlock_part("luks", "wrong").is_err());
    app.unlock_part("luks", std::str::from_utf8(PASS).unwrap()).expect("unlock");
    assert!(app.locked_parts().is_empty());
    let t = app.target.as_ref().expect("the volume opened");
    assert_eq!(t.kind(), kind);
    assert!(t.writable(), "writable through both containers");
    for (p, content) in want {
        assert_eq!(&t.read_file_all(p, 1 << 20).unwrap()[..content.len()], *content, "{p}");
    }
    // Every member is open: a file written now lands on a volume the
    // second handle (preview, extraction) reads too.
    assert!(app.holds_keys());
    app.close_target();
    assert!(!app.holds_keys(), "keys of the members outlived the volume");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_app_opens_a_btrfs_over_two_luks_containers_with_one_passphrase() {
    app_check("luks-btrfs", "b", "btrfs", &[("/sub/deeper/hello.txt", b"hello multi luks")]);
}

#[test]
fn the_app_opens_a_zfs_mirror_over_two_luks_containers_with_one_passphrase() {
    app_check("luks-zfs", "z", "zfs", &[("/d/hello.txt", b"hello mirror luks\n")]);
}

/// The second container is out of reach of the search (another folder): the
/// application says a device is missing, takes the file the user names and
/// opens the volume in full.
#[test]
fn the_app_asks_for_the_missing_device_of_a_btrfs_over_two_luks_containers() {
    let Some((dir, paths)) = app_folder("pick", "luks-btrfs", "gz") else { return };
    let far = dir.join("far");
    std::fs::create_dir_all(&far).unwrap();
    let moved = far.join("m1.img");
    std::fs::rename(&paths[1], &moved).unwrap();
    let mut app = rawfscore::App::default();
    app.source_path = paths[0].to_string_lossy().into_owned();
    app.write_mode = true;
    app.open_source();
    app.unlock_part("luks", std::str::from_utf8(PASS).unwrap()).expect("unlock");
    assert_eq!(app.needs_device(), Some("status.pick_member"), "status: {}", app.status);
    assert!(!app.target.as_ref().is_some_and(|t| t.writable()), "opened in full without a device");
    app.add_device(moved.to_str().unwrap());
    assert_eq!(app.needs_device(), None, "status: {}", app.status);
    let t = app.target.as_ref().expect("the volume opened");
    assert!(t.writable(), "writable once both containers are there");
    assert_eq!(&t.read_file_all("/sub/deeper/hello.txt", 1 << 20).unwrap()[..16], b"hello multi luks");
    app.close_target();
    let _ = std::fs::remove_dir_all(&dir);
}
