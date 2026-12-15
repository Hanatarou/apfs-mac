//! Random writes, overwrites and deletions, checked against a model of the
//! expected content and then by the filesystem checker. Skipped without the
//! mkfs tools.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use rawfscore::disk::FileSource;
use rawfscore::fs_btrfs::{BtrfsFs, OpenOptions as BtrfsOptions};
use rawfscore::fs_core::{FileSystem, Result};
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions as Ext4Options};

use crate::data::Rng;

enum Volume {
    Ext(Ext4Fs),
    Btrfs(BtrfsFs),
}

impl Volume {
    fn open(path: &Path, btrfs: bool) -> Volume {
        let source = Box::new(FileSource::open_rw(path.to_str().unwrap()).expect("source"));
        if btrfs {
            let opts = BtrfsOptions { writable: true };
            Volume::Btrfs(BtrfsFs::open_with_opts(source, 0, &opts).expect("btrfs"))
        } else {
            let opts = Ext4Options {
                allow_dirty: false,
                writable: true,
            };
            Volume::Ext(Ext4Fs::open(source, 0, &opts).expect("ext4"))
        }
    }

    fn make_dir(&mut self, path: &str) -> Result<()> {
        match self {
            Volume::Ext(f) => f.make_dir(path),
            Volume::Btrfs(f) => f.make_dir(path),
        }
    }

    fn write(&mut self, path: &str, data: &[u8]) -> Result<()> {
        match self {
            Volume::Ext(f) => f.write_file(path, data),
            Volume::Btrfs(f) => f.write_file(path, data),
        }
    }

    fn delete(&mut self, path: &str) -> Result<()> {
        match self {
            Volume::Ext(f) => f.delete(path, false),
            Volume::Btrfs(f) => f.delete(path, false),
        }
    }

    fn read(&self, path: &str) -> Result<Vec<u8>> {
        match self {
            Volume::Ext(f) => f.read_file_all(path, 1 << 24),
            Volume::Btrfs(f) => f.read_file_all(path, 1 << 24),
        }
    }
}

fn run(kind: &str, extra: &[&str], seed: u64) {
    let btrfs = kind == "btrfs";
    let mkfs = format!("mkfs.{kind}");
    if Command::new(&mkfs).arg("-V").output().is_err() {
        eprintln!("skipping: {mkfs} not installed");
        return;
    }
    let case = format!("{kind} {extra:?} seed {seed}");
    let path = std::env::temp_dir().join(format!(
        "rawfs-r-{kind}-{seed}-{}-{}.img",
        extra.len(),
        std::process::id()
    ));
    let file = std::fs::File::create(&path).expect("image");
    file.set_len(400 << 20).expect("size");
    let force: &[&str] = if btrfs { &["-q", "-f"] } else { &["-q", "-F"] };
    assert!(
        Command::new(&mkfs)
            .args(force)
            .args(extra)
            .arg(&path)
            .status()
            .expect("mkfs")
            .success()
    );

    let mut rng = Rng(seed * 0x9E37_79B9);
    let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut volume = Volume::open(&path, btrfs);
    for d in 0..4 {
        volume.make_dir(&format!("/d{d}")).expect("mkdir");
    }
    for op in 0..800u32 {
        let name = format!("/d{}/file-{:03}", rng.below(4), rng.below(200));
        let result = if rng.below(10) < 3 {
            if model.contains_key(&name) {
                volume.delete(&name).map(|()| {
                    model.remove(&name);
                })
            } else {
                Ok(())
            }
        } else {
            let len = match rng.below(10) {
                0 => 0,
                1..=6 => rng.below(5_000),
                7 | 8 => rng.below(100_000),
                _ => rng.below(2_000_000),
            } as usize;
            let data: Vec<u8> = (0..len).map(|i| (i as u32 ^ op) as u8).collect();
            volume.write(&name, &data).map(|()| {
                model.insert(name, data);
            })
        };
        // The only refusals expected are for lack of space.
        if let Err(e) = result {
            assert!(e.to_string().contains("space"), "{case}, step {op}: {e}");
        }
    }
    for (name, data) in &model {
        assert_eq!(&volume.read(name).expect(name), data, "{case}: {name}");
    }
    drop(volume);

    let mut check = if btrfs {
        let mut c = Command::new("btrfs");
        c.args(["check", "--check-data-csum"]);
        c
    } else {
        let mut c = Command::new("e2fsck");
        c.args(["-f", "-n"]);
        c
    };
    let out = check.arg(&path).output().expect("checker");
    let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "{case}:\n{}",
        text.chars().take(2500).collect::<String>()
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn random_operations_ext4() {
    for seed in 1..=2 {
        run("ext4", &[], seed);
        run("ext4", &["-b", "1024"], seed);
    }
}

#[test]
fn random_operations_btrfs() {
    for seed in 1..=2 {
        run("btrfs", &[], seed);
        run("btrfs", &["-n", "4096"], seed);
    }
}
