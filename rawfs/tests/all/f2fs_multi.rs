//! F2FS over several devices: opened, read and written through the joined
//! devices, with fsck.f2fs (run where the images are, as the superblock
//! names the devices) as the judge.

use std::path::PathBuf;
use std::process::Command;

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_f2fs::F2fsFs;

use crate::f2fs_util::run;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make(name: &str, devices: usize) -> Option<Dir> {
    let dir = Dir(std::env::temp_dir().join(format!("rawfs-f2m-{name}-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).ok()?;
    let names: Vec<String> = (0..devices).map(|i| format!("d{i}.img")).collect();
    for n in &names {
        std::fs::File::create(dir.0.join(n)).ok()?.set_len(160 << 20).ok()?;
    }
    let mut args = vec!["-q".to_string(), "-f".into()];
    for n in &names[1..] {
        args.extend(["-c".into(), n.clone()]);
    }
    args.push(names[0].clone());
    let ok = Command::new("mkfs.f2fs")
        .args(&args)
        .current_dir(&dir.0)
        .output()
        .ok()?
        .status
        .success();
    if !ok {
        eprintln!("skipping: mkfs.f2fs -c");
        return None;
    }
    Some(dir)
}

fn sources(dir: &Dir, devices: usize, rw: bool) -> Vec<(Box<dyn DiskSource>, u64)> {
    (0..devices)
        .map(|i| {
            let p = dir.0.join(format!("d{i}.img"));
            let s = if rw {
                FileSource::open_rw(p.to_str().unwrap())
            } else {
                FileSource::open(p.to_str().unwrap())
            }
            .expect("open");
            (Box::new(s) as Box<dyn DiskSource>, 0)
        })
        .collect()
}

fn put(fs: &mut F2fsFs, path: &str, data: &[u8]) {
    let mut r = data;
    fs.write_from(path, data.len() as u64, &mut r).unwrap_or_else(|e| panic!("{path}: {e}"));
}

fn fsck(dir: &Dir, when: &str) {
    let o = Command::new("fsck.f2fs")
        .args(["-f", "--dry-run", "d0.img"])
        .current_dir(&dir.0)
        .output()
        .expect("fsck.f2fs");
    let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    let bad = text.lines().any(|l| {
        l.contains("[ERROR]")
            || l.contains("[Fail]")
            || l.contains("[ASSERT]")
            || l.contains("[FIX]")
            || l.contains("Invalid")
            || l.contains("Wrong")
            || l.contains("not match")
    });
    assert!(
        o.status.success() && !bad && text.contains("[FSCK] other corrupted bugs"),
        "{when}:\n{text}"
    );
}

fn data(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(13).wrapping_add(seed) ^ (i >> 12) as u8).collect()
}

#[test]
fn f2fs_multi_device_reads_and_writes() {
    let _ = run;
    for devices in [2usize, 3] {
        let Some(dir) = make(&format!("m{devices}"), devices) else {
            return;
        };
        fsck(&dir, "fresh");
        // refused alone: the volume is not on one device
        let single = F2fsFs::open(
            sources(&dir, 1, false).pop().unwrap().0,
            0,
            false,
        );
        assert!(single.is_err());
        let big = data(190 << 20, 3);
        {
            let mut fs = F2fsFs::open_devices(sources(&dir, devices, true), true).expect("open");
            assert!(fs.writable(), "not writable");
            fs.make_dir("/d").unwrap();
            put(&mut fs, "/d/big", &big);
            for k in 0..30 {
                put(&mut fs, &format!("/d/s{k}"), &data(3000 + k * 1111, k as u8));
            }
            fs.delete("/d/s4", false).unwrap();
        }
        fsck(&dir, &format!("{devices} devices after writes"));
        let fs = F2fsFs::open_devices(sources(&dir, devices, false), false).expect("reopen");
        assert!(fs.read_file_all("/d/big", 200 << 20).unwrap() == big);
        assert_eq!(fs.read_file_all("/d/s9", 1 << 20).unwrap(), data(3000 + 9 * 1111, 9));
        // the data really spread over the devices
        for i in 1..devices {
            let p = dir.0.join(format!("d{i}.img"));
            let bytes = std::fs::read(&p).unwrap();
            assert!(bytes.iter().filter(|&&b| b != 0).count() > (1 << 20), "device {i} stayed empty");
        }
        // a missing device is refused
        let short = F2fsFs::open_devices(sources(&dir, devices - 1, false), false);
        assert!(short.is_err());
    }
}
