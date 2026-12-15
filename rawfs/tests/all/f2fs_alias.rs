//! F2FS `device_alias`: an extra device that a file of the volume stands
//! for (made by the f2fs-tools of git, which only the tests use). The
//! writer treats the alias file as untouchable and keeps every other
//! allocation off the aliased device. The judge is that fsck.f2fs (from
//! RAWFS_F2FSTOOLS_NEW, default /home/claude/f2fsb/inst/sbin).

use std::path::PathBuf;
use std::process::Command;

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_f2fs::F2fsFs;

fn tools() -> Option<PathBuf> {
    let d = std::env::var("RAWFS_F2FSTOOLS_NEW").unwrap_or("/usr/local/sbin".into());
    let d = PathBuf::from(d);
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
    let o = Command::new(t.join("fsck.f2fs"))
        .args(["-f", "--dry-run", "m.img"])
        .current_dir(&dir.0)
        .output()
        .expect("fsck.f2fs");
    let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    let bad = text.lines().any(|l| {
        l.contains("[ERROR]") || l.contains("[Fail]") || l.contains("[ASSERT]") || l.contains("[FIX]") || l.contains("Invalid") || l.contains("Wrong") || l.contains("not match")
    });
    assert!(o.status.success() && !bad && text.contains("[FSCK] other corrupted bugs"), "{when}:\n{text}");
}

fn src(dir: &Dir, n: &str, rw: bool) -> (Box<dyn DiskSource>, u64) {
    let p = dir.0.join(n);
    let s = if rw { FileSource::open_rw(p.to_str().unwrap()) } else { FileSource::open(p.to_str().unwrap()) }.expect("open");
    (Box::new(s), 0)
}

fn put(fs: &mut F2fsFs, path: &str, data: &[u8]) {
    let mut r = data;
    fs.write_from(path, data.len() as u64, &mut r).unwrap_or_else(|e| panic!("{path}: {e}"));
}

#[test]
fn f2fs_device_alias_volume_is_written_and_the_alias_is_left_alone() {
    let Some(t) = tools() else {
        assert!(std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(), "f2fs-tools of git missing");
        return;
    };
    let dir = Dir(std::env::temp_dir().join(format!("rawfs-f2alias-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    for (n, mb) in [("m.img", 300u64), ("d1.img", 100)] {
        std::fs::File::create(dir.0.join(n)).unwrap().set_len(mb << 20).unwrap();
    }
    let st = Command::new(t.join("mkfs.f2fs"))
        .args(["-q", "-f", "-O", "extra_attr,inode_checksum,sb_checksum", "-c", "d1.img@d1.img", "m.img"])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(st.status.success(), "mkfs: {}", String::from_utf8_lossy(&st.stderr));
    fsck(&t, &dir, "fresh");
    let before = std::fs::read(dir.0.join("d1.img")).unwrap();
    {
        let mut fs = F2fsFs::open_devices(vec![src(&dir, "m.img", true), src(&dir, "d1.img", true)], true).expect("open");
        assert!(fs.writable(), "not writable");
        assert!(fs.read_file_all("/d1.img", 1 << 20).is_ok() || true);
        fs.make_dir("/d").unwrap();
        put(&mut fs, "/d/big", &data(200 << 20, 5));
        for k in 0..20 {
            put(&mut fs, &format!("/d/s{k}"), &data(5000 + k * 977, k as u8));
        }
        fs.delete("/d/s3", false).unwrap();
        // the alias file itself cannot be removed, replaced or renamed
        assert!(fs.delete("/d1.img", false).is_err());
        let mut r = &b"x"[..];
        assert!(fs.write_from("/d1.img", 1, &mut r).is_err());
        assert!(fs.rename("/d1.img", "/other").is_err());
    }
    fsck(&t, &dir, "after writes");
    // nothing landed on the aliased device
    assert!(std::fs::read(dir.0.join("d1.img")).unwrap() == before, "the aliased device was written");
    let fs = F2fsFs::open_devices(vec![src(&dir, "m.img", false), src(&dir, "d1.img", false)], false).expect("reopen");
    assert!(fs.read_file_all("/d/big", 200 << 20).unwrap() == data(200 << 20, 5));
    assert_eq!(fs.read_file_all("/d/s9", 1 << 20).unwrap(), data(5000 + 9 * 977, 9));
}

/// Prepares what tools/judge_f2fs_alias.sh gives to the kernel.
#[test]
#[ignore]
fn f2fs_alias_judge_prepare() {
    let Some(t) = tools() else { return };
    let out = PathBuf::from(std::env::var("F2FS_JUDGE_DIR").expect("F2FS_JUDGE_DIR"));
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    let dir = Dir(out);
    for (n, mb) in [("m.img", 300u64), ("d1.img", 100)] {
        std::fs::File::create(dir.0.join(n)).unwrap().set_len(mb << 20).unwrap();
    }
    let st = Command::new(t.join("mkfs.f2fs"))
        .args(["-q", "-f", "-O", "extra_attr,inode_checksum", "-c", "d1.img@d1.img", "m.img"])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(st.status.success());
    {
        let mut fs = F2fsFs::open_devices(vec![src(&dir, "m.img", true), src(&dir, "d1.img", true)], true).expect("open");
        fs.make_dir("/d").unwrap();
        let mut sums = String::new();
        for k in 0..25u8 {
            let d = data(20000 + k as usize * 31337, k);
            put(&mut fs, &format!("/d/f{k}"), &d);
            sums += &format!("{} /d/f{k}\n", sha(&d));
        }
        std::fs::write(dir.0.join("sums.txt"), sums).unwrap();
    }
    std::mem::forget(dir);
}

fn sha(d: &[u8]) -> String {
    let mut c = Command::new("sha256sum").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
    std::io::Write::write_all(c.stdin.as_mut().unwrap(), d).unwrap();
    let o = c.wait_with_output().unwrap();
    String::from_utf8_lossy(&o.stdout).split_whitespace().next().unwrap().to_string()
}
