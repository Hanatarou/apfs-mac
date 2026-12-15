//! F2FS block addresses are 32 bits (`__le32` in the NAT, in `i_addr` and in
//! the node footers; 0xFFFFFFFF and 0xFFFFFFFE are NEW_ADDR and
//! COMPRESS_ADDR), so no geometry addresses 2^32 blocks or more. The limit is
//! in blocks, not bytes: 4 KiB blocks stop at 16 TiB (the only size the
//! kernel mounts), 16 KiB blocks (f2fs-tools git; the engine's "bigblock"
//! geometry) at 64 TiB. This test makes a sparse 20 TiB image with 16 KiB
//! blocks, which the engine used to refuse as "16 TiB or more", and has
//! `fsck.f2fs` of f2fs-tools git judge what the engine writes to it.

use std::path::PathBuf;
use std::process::Command;

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_f2fs::F2fsFs;

fn tools() -> Option<PathBuf> {
    let d = PathBuf::from(std::env::var("RAWFS_F2FSTOOLS_NEW").unwrap_or("/usr/local/sbin".into()));
    d.join("mkfs.f2fs").exists().then_some(d)
}

#[test]
fn f2fs_16k_blocks_above_16_tib_are_written() {
    let Some(t) = tools() else {
        assert!(std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(), "f2fs-tools of git missing");
        return;
    };
    let img = std::env::temp_dir().join(format!("rawfs-f2fs-addr32-{}.img", std::process::id()));
    struct Rm(PathBuf);
    impl Drop for Rm {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _rm = Rm(img.clone());
    let f = std::fs::File::create(&img).unwrap();
    // A sparse file of 20 TiB needs a file system with such files (xfs,
    // btrfs, f2fs, tmpfs); ext4 stops at 16 TiB.
    if f.set_len(20 << 40).is_err() {
        eprintln!("skipping: no sparse file of 20 TiB here");
        return;
    }
    drop(f);
    let m = Command::new(t.join("mkfs.f2fs")).args(["-q", "-f", "-b", "16384", img.to_str().unwrap()]).output().unwrap();
    if !m.status.success() {
        eprintln!("skipping: mkfs.f2fs refused 20 TiB: {}", String::from_utf8_lossy(&m.stderr));
        return;
    }
    {
        let src = FileSource::open_rw(img.to_str().unwrap()).unwrap();
        let mut fs = F2fsFs::open_devices(vec![(Box::new(src), 0)], true).expect("open");
        assert!(fs.writable(), "a 20 TiB volume of 16 KiB blocks must be written");
        let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        fs.write_from("/big", data.len() as u64, &mut &data[..]).unwrap();
        fs.make_dir("/d").unwrap();
        fs.write_from("/d/x", 5, &mut &b"hello"[..]).unwrap();
    }
    let o = Command::new(t.join("fsck.f2fs")).args(["-f", "--dry-run", img.to_str().unwrap()]).output().unwrap();
    let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    let bad = text.lines().any(|l| l.contains("[ERROR]") || l.contains("[Fail]") || l.contains("Fixing"));
    assert!(o.status.success() && !bad, "fsck.f2fs on 20 TiB of 16 KiB blocks:\n{text}");
}

/// With 4 KiB blocks 2^32 blocks are 16 TiB: a volume that size does not
/// exist in the format, and the engine never offers it for writing.
#[test]
fn f2fs_4k_blocks_stop_at_2_pow_32_blocks() {
    let Some(t) = tools() else { return };
    let img = std::env::temp_dir().join(format!("rawfs-f2fs-addr32-4k-{}.img", std::process::id()));
    let f = std::fs::File::create(&img).unwrap();
    if f.set_len(17 << 40).is_err() {
        let _ = std::fs::remove_file(&img);
        eprintln!("skipping: no sparse file of 17 TiB here");
        return;
    }
    drop(f);
    let m = Command::new(t.join("mkfs.f2fs")).args(["-q", "-f", img.to_str().unwrap()]).output().unwrap();
    if m.status.success() {
        let src = FileSource::open_rw(img.to_str().unwrap()).unwrap();
        if let Ok(fs) = F2fsFs::open_devices(vec![(Box::new(src), 0)], true) {
            assert!(!fs.writable() || fs.info().block_count < 1 << 32, "more than 2^32 blocks written");
        }
    }
    let _ = std::fs::remove_file(&img);
}
