//! Old UFS1 volumes with rotational tables: several cylinders per group,
//! several rotational positions, `fs_old_flags` without FS_FLAGS_UPDATED.
//! Fixture "ufsold" (tools/make_ufs_old_netbsd.sh); NetBSD's fsck_ffs
//! (RAWFS_NBSD_FSCK) checks cg_btot and cg_b exactly as pass 5 does.

use crate::ufs_util::*;

fn netbsd_fsck() -> Option<std::path::PathBuf> {
    match nbsd_fsck() {
        Some(p) => Some(p.into()),
        None => {
            eprintln!("skipping: RAWFS_NBSD_FSCK not set");
            assert!(std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(), "NetBSD fsck_ffs missing");
            None
        }
    }
}

fn fsck_ok(tool: &std::path::Path, img: &std::path::Path, when: &str) {
    let out = std::process::Command::new(tool)
        .args(["-n", "-f"])
        .arg(img)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run fsck_ffs");
    let text = String::from_utf8_lossy(&out.stdout).to_string()
        + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{when}: fsck_ffs says\n{text}");
}

#[test]
fn a_rotational_volume_is_writable_and_passes_the_netbsd_fsck() {
    let Some(img) = fixture("ufsold") else { return };
    let tool = netbsd_fsck();
    if let Some(t) = &tool {
        fsck_ok(t, img.path(), "fixture");
    }
    let mut fs = open_rw(&img);
    assert!(fs.writable(), "{:?}", fs.info().warnings);
    let data: Vec<u8> = (0..400_000u32).map(|i| (i % 253) as u8).collect();
    fs.write_from("/new_big", data.len() as u64, &mut &data[..]).unwrap();
    fs.make_dir("/nd").unwrap();
    for i in 0..40 {
        fs.write_from(&format!("/nd/f{i}"), 700, &mut &vec![i as u8; 700][..]).unwrap();
    }
    for i in (0..40).step_by(3) {
        fs.delete(&format!("/nd/f{i}"), false).unwrap();
    }
    fs.delete("/new_big", false).unwrap();
    fs.write_from("/again", data.len() as u64, &mut &data[..]).unwrap();
    drop(fs);
    if let Some(t) = &tool {
        fsck_ok(t, img.path(), "after writes");
    }
    let fs = open_ro(&img);
    assert_eq!(fs.read_file_all("/again", 1 << 20).unwrap(), data);
    assert_eq!(fs.read_file_all("/nd/f1", 1000).unwrap(), vec![1u8; 700]);
}

#[test]
fn a_cut_on_a_rotational_volume_never_corrupts_it() {
    let Some(base) = fixture("ufsold") else { return };
    drop(base);
    for left in [1usize, 2, 4, 7, 12, 20, 33] {
        let img = fixture("ufsold").unwrap();
        {
            let mut fs = open_cut(img.path(), left);
            let _ = fs.write_from("/c", 90_000, &mut &vec![3u8; 90_000][..]);
            let _ = fs.make_dir("/cd");
        }
        let r = check(&img.bytes());
        assert!(r.fatal.is_empty(), "cut after {left}: {:?}", r.fatal);
    }
}
