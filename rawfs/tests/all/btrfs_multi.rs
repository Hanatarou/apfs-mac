//! Volumes over several devices, judged by `btrfs check` and the kernel.

use std::path::{Path, PathBuf};
use std::process::Command;

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_btrfs::{BtrfsFs, OpenOptions};
use rawfscore::fs_core::FileSystem;

use crate::btrfs_safety::{MOUNT, pattern};

fn run(tool: &str, args: &[&str]) -> (bool, String) {
    match Command::new(tool).args(args).output() {
        Ok(o) => (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
        ),
        Err(e) => (false, e.to_string()),
    }
}

struct Set(Vec<PathBuf>);

impl Drop for Set {
    fn drop(&mut self) {
        if std::env::var_os("RAWFS_KEEP").is_some() {
            eprintln!("kept {:?}", self.0);
            return;
        }
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Loop devices of a set, detached on the way out.
struct Loops(Vec<String>);

impl Drop for Loops {
    fn drop(&mut self) {
        for l in &self.0 {
            let _ = run("losetup", &["-d", l]);
        }
        let _ = run("btrfs", &["device", "scan", "--forget"]);
    }
}

impl Set {
    fn new(name: &str, sizes: &[u64], mkfs: &[&str]) -> Option<Set> {
        let paths: Vec<PathBuf> = (0..sizes.len())
            .map(|i| {
                std::env::temp_dir().join(format!("rawfs-m-{name}-{i}-{}.img", std::process::id()))
            })
            .collect();
        for (p, mib) in paths.iter().zip(sizes) {
            let f = std::fs::File::create(p).expect("create");
            f.set_len(mib << 20).expect("size");
        }
        let set = Set(paths);
        let mut args = vec!["-q", "-f"];
        args.extend_from_slice(mkfs);
        args.extend(set.0.iter().map(|p| p.to_str().unwrap()));
        let (ok, text) = run("mkfs.btrfs", &args);
        if !ok {
            eprintln!("skipping: mkfs.btrfs: {text}");
            return None;
        }
        set.linux(|_| {})?;
        Some(set)
    }

    /// Attaches the images, runs `work` on the mount point, then checks.
    fn linux(&self, work: impl FnOnce(&Path)) -> Option<()> {
        let _one = MOUNT.lock().unwrap_or_else(|e| e.into_inner());
        let mut loops = Loops(Vec::new());
        for p in &self.0 {
            let (ok, text) = run("losetup", &["-f", "--show", p.to_str().unwrap()]);
            if !ok {
                eprintln!("skipping: losetup: {text}");
                return None;
            }
            loops.0.push(text.trim().to_string());
        }
        let mut args = vec!["device", "scan"];
        args.extend(loops.0.iter().map(String::as_str));
        let (ok, text) = run("btrfs", &args);
        assert!(ok, "{text}");
        let (ok, text) = run("btrfs", &["check", "--check-data-csum", &loops.0[0]]);
        assert!(ok, "btrfs check:\n{text}");
        let dir = self.0[0].with_extension("mnt");
        std::fs::create_dir_all(&dir).expect("mount point");
        let (ok, text) = run("mount", &[&loops.0[0], dir.to_str().unwrap()]);
        assert!(ok, "mount: {text}");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&dir)));
        let _ = run("umount", &[dir.to_str().unwrap()]);
        let _ = std::fs::remove_dir(&dir);
        if let Err(e) = result {
            std::panic::resume_unwind(e);
        }
        Some(())
    }

    /// Like `linux` with the last device left out (mounted degraded, read
    /// only), so that every read of its share is rebuilt from parity.
    fn linux_degraded(&self, work: impl FnOnce(&Path)) {
        let _one = MOUNT.lock().unwrap_or_else(|e| e.into_inner());
        let mut loops = Loops(Vec::new());
        for p in &self.0 {
            let (ok, text) = run("losetup", &["-f", "--show", p.to_str().unwrap()]);
            assert!(ok, "losetup: {text}");
            loops.0.push(text.trim().to_string());
        }
        let mut args = vec!["device", "scan"];
        args.extend(loops.0.iter().map(String::as_str));
        let (ok, text) = run("btrfs", &args);
        assert!(ok, "{text}");
        // forget the last device: the kernel then finds it missing
        let last = loops.0.pop().expect("devices");
        let _ = run("losetup", &["-d", &last]);
        let dir = self.0[0].with_extension("mnt");
        std::fs::create_dir_all(&dir).expect("mount point");
        let (ok, text) = run("mount", &["-o", "degraded,ro", &loops.0[0], dir.to_str().unwrap()]);
        assert!(ok, "mount degraded: {text}");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&dir)));
        let _ = run("umount", &[dir.to_str().unwrap()]);
        let _ = std::fs::remove_dir(&dir);
        if let Err(e) = result {
            std::panic::resume_unwind(e);
        }
    }

    fn sources(&self, which: &[usize]) -> Vec<(Box<dyn DiskSource>, u64)> {
        which
            .iter()
            .map(|&i| {
                let src = FileSource::open_rw(self.0[i].to_str().unwrap()).expect("open");
                (Box::new(src) as Box<dyn DiskSource>, 0)
            })
            .collect()
    }

    fn open(&self, writable: bool) -> rawfscore::fs_core::Result<BtrfsFs> {
        let all: Vec<usize> = (0..self.0.len()).collect();
        BtrfsFs::open_devices(self.sources(&all), &OpenOptions { writable })
    }
}

fn scrub(m: &Path) {
    let (ok, text) = run(
        "btrfs",
        &["scrub", "start", "-B", "-r", m.to_str().unwrap()],
    );
    assert!(ok && text.contains("no errors found"), "scrub: {text}");
}

#[test]
fn profiles_over_several_devices() {
    let cases: [(&str, &str, usize); 7] = [
        ("single", "single", 2),
        ("raid0", "raid0", 3),
        ("raid1", "raid1", 2),
        ("raid10", "raid10", 4),
        ("raid1c3", "raid1c3", 3),
        ("raid1c4", "raid1c4", 4),
        ("raid1", "raid1", 3),
    ];
    for (n, (data, meta, devices)) in cases.into_iter().enumerate() {
        let name = format!("{data}-{n}");
        let sizes = vec![700; devices];
        let Some(set) = Set::new(&name, &sizes, &["-d", data, "-m", meta]) else {
            return;
        };
        let old = pattern(3 << 20, 1);
        set.linux(|m| std::fs::write(m.join("linux"), &old).unwrap());
        // large enough to need new chunks
        let big = pattern(400 << 20, 2);
        {
            let mut fs = set.open(true).expect("open rw");
            assert_eq!(fs.read_file_all("/linux", 4 << 20).expect("read"), old);
            fs.make_dir("/d").expect("mkdir");
            fs.write_file("/d/big", &big).expect(&name);
            fs.write_file("/d/small", b"abc").expect("small");
            fs.rename("/linux", "/d/linux").expect("rename");
            assert_eq!(
                fs.read_file_all("/d/big", 500 << 20).expect("back"),
                big,
                "{name}"
            );
        }
        set.linux(|m| {
            assert_eq!(std::fs::read(m.join("d/big")).unwrap(), big, "{name}");
            assert_eq!(std::fs::read(m.join("d/linux")).unwrap(), old, "{name}");
            scrub(m);
        });
        set.open(true)
            .expect("reopen")
            .delete("/d", true)
            .expect("delete");
        set.linux(|_| {});
    }
}

#[test]
fn a_missing_device_is_read_when_copies_exist_and_never_written() {
    let Some(set) = Set::new("degraded", &[400, 400], &["-d", "raid1", "-m", "raid1"]) else {
        return;
    };
    let data = pattern(2 << 20, 4);
    set.linux(|m| std::fs::write(m.join("f"), &data).unwrap());
    for which in [0, 1] {
        let fs = BtrfsFs::open_devices(set.sources(&[which]), &OpenOptions { writable: false })
            .expect("degraded read");
        assert_eq!(fs.read_file_all("/f", 4 << 20).expect("read"), data);
        let refused = BtrfsFs::open_devices(set.sources(&[which]), &OpenOptions { writable: true });
        assert!(
            refused
                .err()
                .expect("refused")
                .to_string()
                .contains("devices"),
            "writing degraded"
        );
    }
}

/// RAID 5/6: written here, then read, checked and scrubbed (parity included)
/// by the kernel; the parity the kernel left is also what this code computes.
#[test]
fn parity_profiles_are_read_and_written() {
    for (data, devices) in [("raid5", 3), ("raid6", 4)] {
        let Some(set) = Set::new(data, &vec![400; devices], &["-d", data, "-m", data]) else {
            return;
        };
        let content = pattern(5 << 20, 6);
        set.linux(|m| std::fs::write(m.join("f"), &content).unwrap());
        {
            let fs = set.open(false).expect("read");
            assert_eq!(fs.read_file_all("/f", 8 << 20).expect("read"), content, "{data}");
            assert_eq!(fs.raid56_problems().expect("parity"), Vec::<String>::new(), "{data}: kernel parity");
        }
        let big = pattern(60 << 20, 7);
        {
            let mut fs = set.open(true).expect("open rw");
            fs.make_dir("/d").unwrap();
            fs.write_file("/d/big", &big).expect(data);
            for k in 0..25 {
                fs.write_file(&format!("/d/s{k}"), &pattern(1000 + k * 977, k as u8)).unwrap();
            }
            fs.write_file("/f", &pattern(100_000, 9)).unwrap();
            fs.delete("/d/s3", false).unwrap();
            assert_eq!(fs.raid56_problems().unwrap(), Vec::<String>::new(), "{data}: after writes");
        }
        set.linux(|m| {
            assert_eq!(std::fs::read(m.join("d/big")).unwrap(), big, "{data}");
            assert_eq!(std::fs::read(m.join("f")).unwrap(), pattern(100_000, 9), "{data}");
            assert_eq!(std::fs::read(m.join("d/s5")).unwrap(), pattern(1000 + 5 * 977, 5), "{data}");
            scrub(m);
        });
        // with a device gone the kernel rebuilds from parity: what was
        // written here is only intact when its parity is right
        let (kept, _) = (set.0.len(), ());
        assert!(kept >= 3);
        set.linux_degraded(|m| {
            assert_eq!(std::fs::read(m.join("d/big")).unwrap(), big, "{data}: degraded");
        });
        // this program rebuilds the missing strips itself: every device on
        // its own, and (RAID 6) every pair
        let all: Vec<usize> = (0..devices).collect();
        let mut gone: Vec<Vec<usize>> = (0..devices).map(|d| vec![d]).collect();
        if data == "raid6" {
            for a in 0..devices {
                for b in a + 1..devices {
                    gone.push(vec![a, b]);
                }
            }
        }
        for lost in gone {
            let keep: Vec<usize> = all.iter().copied().filter(|d| !lost.contains(d)).collect();
            let fs = BtrfsFs::open_devices(set.sources(&keep), &OpenOptions { writable: false })
                .unwrap_or_else(|e| panic!("{data} without {lost:?}: {e}"));
            assert!(
                fs.read_file_all("/d/big", 128 << 20).expect("read big") == big,
                "{data} without {lost:?}: big"
            );
            assert_eq!(
                fs.read_file_all("/f", 1 << 20).expect("read f"),
                pattern(100_000, 9),
                "{data} without {lost:?}"
            );
            assert_eq!(
                fs.read_file_all("/d/s5", 1 << 20).expect("read s5"),
                pattern(1000 + 5 * 977, 5),
                "{data} without {lost:?}"
            );
        }
        // three devices of RAID 6 gone cannot be rebuilt
        if data == "raid6" {
            let fs = BtrfsFs::open_devices(set.sources(&[0]), &OpenOptions { writable: false });
            if let Ok(fs) = fs {
                assert!(fs.read_file_all("/d/big", 128 << 20).is_err(), "too many missing");
            }
        }
    }
}

/// A write that needs new RAID 5/6 block groups.
#[test]
fn parity_profiles_get_new_block_groups() {
    for (data, devices) in [("raid5", 3), ("raid6", 4)] {
        let Some(set) = Set::new(&format!("{data}-grow"), &vec![500; devices], &["-d", data, "-m", data]) else {
            return;
        };
        let big = pattern(300 << 20, 11);
        {
            let mut fs = set.open(true).expect("open rw");
            fs.write_file("/big", &big).unwrap_or_else(|e| panic!("{data}: {e}"));
            assert_eq!(fs.raid56_problems().unwrap(), Vec::<String>::new(), "{data}");
        }
        set.linux(|m| {
            let got = std::fs::read(m.join("big")).unwrap();
            let bad = got.iter().zip(&big).position(|(a, b)| a != b);
            assert!(got.len() == big.len() && bad.is_none(), "{data}: len {} first difference {bad:?}", got.len());
            scrub(m);
        });
    }
}
