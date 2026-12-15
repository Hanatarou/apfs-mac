//! `rename_over` on ext4 and btrfs, judged by e2fsck and `btrfs check`.

use std::path::Path;
use std::process::Command;

use rawfscore::fs_btrfs::{BtrfsFs, OpenOptions as BtrfsOpts};
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions as ExtOpts};

use crate::rename_suite::{Harness, Img, boxed_cut, plain_copy, run_suite};

fn blank(name: &str, mib: u64, mkfs: &str, args: &[&str]) -> Option<Img> {
    let p = std::env::temp_dir().join(format!("rawfs-ro-{name}-{}.img", std::process::id()));
    let f = std::fs::File::create(&p).ok()?;
    f.set_len(mib << 20).ok()?;
    let img = Img(p);
    let ok = Command::new(mkfs)
        .args(args)
        .arg(&img.0)
        .output()
        .ok()?
        .status
        .success();
    ok.then_some(img)
}

fn ext4_open(path: &Path, writes: usize) -> Option<Ext4Fs> {
    Ext4Fs::open(
        boxed_cut(path, writes),
        0,
        &ExtOpts {
            allow_dirty: false,
            writable: true,
        },
    )
    .ok()
}

fn ext4_check(path: &Path, when: &str) {
    let o = Command::new("e2fsck")
        .args(["-f", "-n"])
        .arg(path)
        .output()
        .expect("e2fsck");
    assert!(
        o.status.success(),
        "{when}:\n{}",
        String::from_utf8_lossy(&o.stdout)
    );
}

fn btrfs_open(path: &Path, writes: usize) -> Option<BtrfsFs> {
    BtrfsFs::open_with_opts(boxed_cut(path, writes), 0, &BtrfsOpts { writable: true }).ok()
}

fn btrfs_check(path: &Path, when: &str) {
    let o = Command::new("btrfs")
        .args(["check", "--check-data-csum"])
        .arg(path)
        .output()
        .expect("btrfs check");
    assert!(
        o.status.success(),
        "{when}:\n{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
}

fn ext4(name: &'static str, features: &'static [&'static str]) {
    if !have("mkfs.ext4") {
        eprintln!("skipping: e2fsprogs not installed");
        return;
    }
    let make: fn() -> Option<Img> = match features.len() {
        0 => || blank("e4a", 64, "mkfs.ext4", &["-q", "-F"]),
        _ => || blank("e4b", 64, "mkfs.ext4", &["-q", "-F", "-O", "^has_journal"]),
    };
    run_suite(&Harness {
        name,
        make,
        open_rw: ext4_open,
        check: ext4_check,
        protect: true,
        xattr: Some("user.t"),
        dir_over_empty: true,
        cut_stride: 1,
        cut: features.is_empty(),
        noop_exact: true,
        recover: None,
        both_names: false,
        open_ro: None,
        export: None,
        copy: plain_copy,
        prep: None,
    });
}

#[test]
fn ext4_rename_over() {
    ext4("ext4 journaled", &[]);
}

#[test]
fn ext4_rename_over_no_journal() {
    ext4("ext4 no journal", &["x"]);
}

#[test]
fn btrfs_rename_over() {
    if !have("mkfs.btrfs") {
        eprintln!("skipping: btrfs-progs not installed");
        return;
    }
    run_suite(&Harness {
        name: "btrfs",
        make: || blank("bt", 300, "mkfs.btrfs", &["-q", "-f"]),
        open_rw: btrfs_open,
        check: btrfs_check,
        protect: true,
        xattr: Some("user.t"),
        dir_over_empty: true,
        cut_stride: 1,
        cut: true,
        noop_exact: false,
        recover: None,
        both_names: false,
        open_ro: None,
        export: None,
        copy: plain_copy,
        prep: None,
    });
}
