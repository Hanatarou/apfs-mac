//! Simple quotas (`mkfs.btrfs -O squota`): every extent made by the writer
//! carries its owner and is charged to the subvolume's qgroup, and the
//! charge is returned when the extent goes. Judged by
//! `btrfs check --qgroup-report`, which recounts everything (btrfs-progs
//! 6.7 or newer; older ones do not know simple quotas).

use std::path::{Path, PathBuf};
use std::process::Command;

use rawfscore::disk::FileSource;
use rawfscore::fs_btrfs::{BtrfsFs, OpenOptions};
use rawfscore::fs_core::FileSystem;

/// A btrfs-progs tool: the one in `RAWFS_BTRFS_NEW` (a directory with a newer
/// build) when that is set, else the one on the PATH. Simple quotas and zoned
/// volumes need 6.7 or newer; older ones are good for the other tests.
pub fn tool(name: &str) -> Command {
    match std::env::var_os("RAWFS_BTRFS_NEW") {
        Some(dir) => Command::new(Path::new(&dir).join(name)),
        None => Command::new(name),
    }
}

/// btrfs-progs that can make and check simple quotas.
pub fn tools() -> bool {
    let ok = tool("btrfs")
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|t| {
            let v = t.lines().next()?.split_whitespace().last()?.trim_start_matches('v').to_string();
            let mut p = v.split('.').map(|x| x.parse::<u32>().unwrap_or(0));
            Some((p.next()?, p.next()?))
        })
        .is_some_and(|(a, b)| (a, b) >= (6, 7));
    if !ok {
        eprintln!("skipping: btrfs-progs 6.7 or newer missing");
        crate::strict::missing("btrfs-progs >= 6.7");
    }
    ok
}

fn open(img: &Path) -> BtrfsFs {
    let s = FileSource::open_rw(img.to_str().unwrap()).expect("open image");
    BtrfsFs::open_with_opts(Box::new(s), 0, &OpenOptions { writable: true }).expect("open btrfs")
}

fn check(img: &Path, when: &str) {
    let o = tool("btrfs")
        .args(["check", "--check-data-csum", "--qgroup-report"])
        .arg(img)
        .output()
        .expect("btrfs check");
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert!(o.status.success(), "{when}: btrfs check:\n{text}");
    // The report is printed for every group; the "compressed" numbers are
    // not kept with simple quotas, so only the plain ones are compared.
    let number = |l: &str| l.split_whitespace().nth(2).map(str::to_string);
    let ours: Vec<_> = text.lines().filter(|l| l.starts_with("our:")).map(number).collect();
    let disk: Vec<_> = text.lines().filter(|l| l.starts_with("disk:")).map(number).collect();
    assert!(!ours.is_empty(), "{when}: no qgroup report:\n{text}");
    assert_eq!(ours, disk, "{when}: qgroups differ:\n{text}");
}

fn data(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

fn image(name: &str, feature: &str) -> Option<PathBuf> {
    if !tools() {
        return None;
    }
    let dir = std::env::temp_dir().join(format!("rawfs-sq-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("top.txt"), b"top").unwrap();
    std::fs::write(dir.join("big.bin"), data(300_000, 3)).unwrap();
    let img = dir.with_extension("img");
    let f = std::fs::File::create(&img).unwrap();
    f.set_len(256 << 20).unwrap();
    drop(f);
    let o = tool("mkfs.btrfs")
        .args(["-q", "-f", "-O", feature, "--rootdir"])
        .arg(&dir)
        .arg(&img)
        .output()
        .expect("mkfs.btrfs");
    assert!(o.status.success(), "mkfs.btrfs: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let _ = std::fs::remove_dir_all(&dir);
    Some(img)
}

#[test]
fn squota_numbers_follow_every_write_and_delete() {
    let Some(img) = image("main", "squota") else { return };
    check(&img, "fixture");
    {
        let mut fs = open(&img);
        fs.write_file("/a.bin", &data(700_000, 1)).unwrap();
        fs.write_file("/small.txt", b"inline").unwrap();
        fs.make_dir("/d").unwrap();
        for i in 0..40 {
            fs.write_file(&format!("/d/f{i}"), &data(3000 + i * 97, i as u8)).unwrap();
        }
    }
    check(&img, "after writes");
    {
        let mut fs = open(&img);
        fs.write_file("/a.bin", &data(90_000, 9)).unwrap();
        fs.delete("/d/f3", false).unwrap();
        fs.delete("/big.bin", false).unwrap();
    }
    check(&img, "after overwrite and delete");
    {
        let mut fs = open(&img);
        fs.make_subvolume("/sv").unwrap();
        fs.write_file("/sv/x.bin", &data(400_000, 4)).unwrap();
        fs.make_dir("/sv/dd").unwrap();
        fs.write_file("/sv/dd/y", &data(12_345, 5)).unwrap();
    }
    check(&img, "after a subvolume");
    {
        let mut fs = open(&img);
        fs.write_file("/sv/x.bin", &data(50_000, 6)).unwrap();
        fs.delete("/sv", true).unwrap();
        fs.delete("/d", true).unwrap();
    }
    check(&img, "after deleting the subvolume and a folder");
    let _ = std::fs::remove_file(&img);
}

#[test]
fn squota_survives_reading_back_and_a_kernel_style_recount() {
    let Some(img) = image("back", "squota") else { return };
    let mut fs = open(&img);
    let body = data(1_200_000, 7);
    fs.write_file("/one.bin", &body).unwrap();
    drop(fs);
    let fs = open(&img);
    assert_eq!(fs.read_file_all("/one.bin", u64::MAX).unwrap(), body);
    drop(fs);
    check(&img, "after reopen");
    let _ = std::fs::remove_file(&img);
}

/// Prepares an image for `tools/judge_btrfs_squota.sh` (the kernel mounts
/// it, changes it and recounts): run by the script.
#[test]
#[ignore]
fn squota_judge_prepare() {
    let Ok(out) = std::env::var("RAWFS_JUDGE_IMG") else { return };
    let Some(img) = image("judge", "squota") else { return };
    {
        let mut fs = open(&img);
        fs.write_file("/a.bin", &data(900_000, 1)).unwrap();
        fs.make_subvolume("/sv").unwrap();
        fs.write_file("/sv/x.bin", &data(250_000, 2)).unwrap();
        fs.make_dir("/d").unwrap();
        for i in 0..30 {
            fs.write_file(&format!("/d/f{i}"), &data(2000 + i * 131, i as u8)).unwrap();
        }
        fs.delete("/d/f4", false).unwrap();
    }
    std::fs::copy(&img, out).unwrap();
    let _ = std::fs::remove_file(img);
}
