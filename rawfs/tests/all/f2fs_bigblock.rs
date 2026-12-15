//! F2FS with 16 KiB blocks, without and with `packed_ssa`, made by the
//! mkfs.f2fs of f2fs-tools git and judged by its fsck.f2fs (the kernel on
//! x86 mounts only 4 KiB blocks, so there is no kernel judge).

use std::path::PathBuf;
use std::process::Command;

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_f2fs::F2fsFs;

fn tools() -> Option<PathBuf> {
    let d = PathBuf::from(std::env::var("RAWFS_F2FSTOOLS_NEW").unwrap_or("/usr/local/sbin".into()));
    d.join("mkfs.f2fs").exists().then_some(d)
}

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn data(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed) ^ (i >> 11) as u8).collect()
}

fn fsck(t: &PathBuf, dir: &Dir, when: &str) {
    let o = Command::new(t.join("fsck.f2fs")).args(["-f", "--dry-run", "m.img"]).current_dir(&dir.0).output().expect("fsck.f2fs");
    let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    let bad = text.lines().any(|l| {
        l.contains("[ERROR]") || l.contains("[Fail]") || l.contains("[ASSERT]") || l.contains("[FIX]") || l.contains("Invalid") || l.contains("Wrong") || l.contains("not match")
    });
    assert!(o.status.success() && !bad && text.contains("[FSCK] other corrupted bugs"), "{when}:\n{text}");
}

fn src(dir: &Dir, rw: bool) -> (Box<dyn DiskSource>, u64) {
    let p = dir.0.join("m.img");
    let s = if rw { FileSource::open_rw(p.to_str().unwrap()) } else { FileSource::open(p.to_str().unwrap()) }.expect("open");
    (Box::new(s), 0)
}

fn put(fs: &mut F2fsFs, path: &str, data: &[u8]) {
    let mut r = data;
    fs.write_from(path, data.len() as u64, &mut r).unwrap_or_else(|e| panic!("{path}: {e}"));
}

fn run(features: &str, tag: &str) {
    run_sized(features, tag, 512, false)
}

fn run_sized(features: &str, tag: &str, mb: u64, churn: bool) {
    let Some(t) = tools() else {
        assert!(std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(), "f2fs-tools of git missing");
        return;
    };
    let dir = Dir(std::env::temp_dir().join(format!("rawfs-f2big-{tag}-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    std::fs::File::create(dir.0.join("m.img")).unwrap().set_len(mb << 20).unwrap();
    let st = Command::new(t.join("mkfs.f2fs"))
        .args(["-q", "-f", "-b", "16384", "-O", features, "m.img"])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(st.status.success(), "mkfs: {}", String::from_utf8_lossy(&st.stderr));
    fsck(&t, &dir, "fresh");
    {
        let mut fs = F2fsFs::open_devices(vec![src(&dir, true)], true).expect("open");
        assert!(fs.writable(), "not writable: 16 KiB blocks ({features})");
        fs.make_dir("/d").unwrap();
        put(&mut fs, "/d/big", &data(120 << 20, 5));
        for k in 0..60 {
            put(&mut fs, &format!("/d/s{k}"), &data(300 + k * 4093, k as u8));
        }
        fs.make_dir("/d/sub").unwrap();
        for k in 0..400 {
            put(&mut fs, &format!("/d/sub/n{k:04}"), &data(10 + k, k as u8));
        }
        fs.delete("/d/s3", false).unwrap();
        fs.rename("/d/s4", "/d/renamed").unwrap();
        put(&mut fs, "/d/big", &data(40 << 20, 6));
        if churn {
            // fills a small volume again and again so that the collector and
            // the segments reused with their old summaries are exercised
            for round in 0..8u8 {
                for k in 0..5 {
                    put(&mut fs, &format!("/d/c{k}"), &data(60 << 20, round.wrapping_add(k as u8)));
                }
                fs.delete("/d/c2", false).unwrap();
            }
            put(&mut fs, "/d/big", &data(40 << 20, 6));
        }
    }
    fsck(&t, &dir, "after writes");
    let fs = F2fsFs::open_devices(vec![src(&dir, false)], false).expect("reopen");
    assert!(fs.read_file_all("/d/big", 200 << 20).unwrap() == data(40 << 20, 6));
    assert_eq!(fs.read_file_all("/d/s9", 1 << 20).unwrap(), data(300 + 9 * 4093, 9));
    assert_eq!(fs.read_file_all("/d/renamed", 1 << 20).unwrap(), data(300 + 4 * 4093, 4));
    assert_eq!(fs.read_file_all("/d/sub/n0399", 1 << 20).unwrap(), data(10 + 399, 399u32 as u8));
    // For the kernel judge (tools/judge_f2fs_16k.sh): the image and what it holds.
    if let Some(keep) = std::env::var_os("RAWFS_F2FS16_KEEP") {
        use sha2::{Digest, Sha256};
        let keep = PathBuf::from(keep);
        std::fs::create_dir_all(&keep).unwrap();
        std::fs::copy(dir.0.join("m.img"), keep.join(format!("{tag}.img"))).unwrap();
        let mut m = String::new();
        for p in ["/d/big", "/d/s9", "/d/renamed", "/d/sub/n0000", "/d/sub/n0399"] {
            let d = fs.read_file_all(p, 200 << 20).unwrap();
            let h: String = Sha256::digest(&d).iter().map(|x| format!("{x:02x}")).collect();
            m.push_str(&format!("{h}  {p}\n"));
        }
        std::fs::write(keep.join(format!("{tag}.sha256")), m).unwrap();
    }
}

/// After the kernel (arm64, 16 KiB pages) wrote into the image kept by `run`.
#[test]
#[ignore]
fn f2fs_16k_kernel_judge_check() {
    let Some(keep) = std::env::var_os("RAWFS_F2FS16_KEEP") else { return };
    let t = tools().expect("f2fs-tools of git");
    for tag in ["plain", "packed"] {
        let dir = Dir(std::env::temp_dir().join(format!("rawfs-f2big-judge-{tag}-{}", std::process::id())));
        std::fs::create_dir_all(&dir.0).unwrap();
        std::fs::copy(PathBuf::from(&keep).join(format!("{tag}.img")), dir.0.join("m.img")).unwrap();
        fsck(&t, &dir, &format!("{tag}: after the kernel wrote"));
        {
            let mut fs = F2fsFs::open_devices(vec![src(&dir, true)], true).expect("open");
            assert_eq!(fs.read_file_all("/from-kernel.txt", 1 << 20).unwrap(), b"hello from the 16k kernel\n", "{tag}");
            assert!(fs.read_file_all("/kdir/k1", 8 << 20).unwrap().len() == 3_000_000, "{tag}");
            assert!(fs.lookup("/d/s5").is_err(), "{tag}: the kernel deleted it");
            // and the engine on top of the kernel's work
            put(&mut fs, "/after-kernel", &data(2 << 20, 9));
        }
        fsck(&t, &dir, &format!("{tag}: engine after kernel"));
    }
}

#[test]
fn f2fs_with_16_kib_blocks_is_written() {
    run("extra_attr,inode_checksum,sb_checksum", "plain");
}

#[test]
fn f2fs_with_16_kib_blocks_and_packed_ssa_is_written() {
    run("extra_attr,inode_checksum,sb_checksum,packed_ssa", "packed");
}

#[test]
fn f2fs_with_16_kib_blocks_and_packed_ssa_survives_churn_on_a_small_volume() {
    run_sized("extra_attr,inode_checksum,sb_checksum,packed_ssa", "churn", 640, true);
}
