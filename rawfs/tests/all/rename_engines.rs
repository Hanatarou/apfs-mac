//! `rename_over` on the engines of `fs_engine`, judged by each format's
//! official checker.

use std::path::Path;
use std::process::Command;

use rawfscore::fs_engine::{self, Engine};

use crate::rename_suite::{Harness, Img, boxed_cut, plain_copy, run_suite};

fn blank(tag: &str, mib: u64, tool: &str, args: &[&str]) -> Option<Img> {
    let p = std::env::temp_dir().join(format!("rawfs-ro-{tag}-{}.img", std::process::id()));
    let f = std::fs::File::create(&p).ok()?;
    f.set_len(mib << 20).ok()?;
    let img = Img(p);
    let mut c = Command::new(tool);
    c.args(args).arg(&img.0);
    // mkfs.xfs refuses small volumes unless it believes it runs in xfstests.
    c.env("TEST_DIR", "/tmp")
        .env("TEST_DEV", "/dev/x")
        .env("QA_CHECK_FS", "1");
    let o = c.output().ok()?;
    if !o.status.success() {
        eprintln!("{tool}: {}", String::from_utf8_lossy(&o.stderr));
    }
    o.status.success().then_some(img)
}

pub fn open_kind(kind: &str, path: &Path, writes: usize) -> Option<Box<dyn Engine>> {
    let e = fs_engine::open(kind, boxed_cut(path, writes), 0, true)?.ok()?;
    if !e.writable() {
        // A cut so early that the open itself could not write.
        assert!(
            writes != usize::MAX,
            "{kind} opened read-only: {:?}",
            e.info().warnings
        );
        return None;
    }
    Some(e)
}

fn tool_ok(tool: &str, args: &[&str]) -> bool {
    Command::new(tool).args(args).output().is_ok()
}

fn xfs_open(path: &Path, writes: usize) -> Option<Box<dyn Engine>> {
    open_kind("xfs", path, writes)
}

fn xfs_check(path: &Path, when: &str) {
    crate::verdict::assert_clean("xfs", path, when);
}

fn xfs_recover(path: &Path) {
    let mut fs = rawfscore::fs_xfs::XfsFs::open(boxed_cut(path, usize::MAX), 0, true)
        .expect("open for recovery");
    fs.recover_log().expect("log replay");
}

#[test]
fn xfs_rename_over() {
    if !tool_ok("xfs_repair", &["-V"]) {
        eprintln!("skipping: xfsprogs missing");
        return;
    }
    run_suite(&Harness {
        name: "xfs",
        make: || blank("xfs", 64, "mkfs.xfs", &["-q", "-f"]),
        open_rw: xfs_open,
        check: xfs_check,
        protect: true,
        xattr: Some("user.t"),
        dir_over_empty: true,
        cut_stride: 1,
        cut: true,
        noop_exact: true,
        recover: Some(xfs_recover),
        both_names: false,
        open_ro: None,
        export: None,
        copy: plain_copy,
        prep: None,
    });
}

fn f2fs_open(path: &Path, writes: usize) -> Option<Box<dyn Engine>> {
    open_kind("f2fs", path, writes)
}

fn f2fs_check(path: &Path, when: &str) {
    if let Err(e) = crate::f2fs_util::fsck_path(path) {
        panic!("{when}: fsck.f2fs\n{e}");
    }
}

#[test]
fn f2fs_rename_over() {
    if !tool_ok("fsck.f2fs", &["-V"]) {
        eprintln!("skipping: f2fs-tools missing");
        return;
    }
    run_suite(&Harness {
        name: "f2fs",
        make: || {
            blank(
                "f2fs",
                96,
                "mkfs.f2fs",
                &[
                    "-q",
                    "-f",
                    "-O",
                    "extra_attr,inode_checksum,flexible_inline_xattr,sb_checksum",
                ],
            )
        },
        open_rw: f2fs_open,
        check: f2fs_check,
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

fn hfsplus_open(path: &Path, writes: usize) -> Option<Box<dyn Engine>> {
    open_kind("hfsplus", path, writes)
}

fn hfsplus_check(path: &Path, when: &str) {
    crate::hfsplus_util::fsck(path, when);
}

fn hfsplus_case(name: &'static str, tag: &'static str, args: &'static [&'static str]) {
    if !tool_ok("fsck.hfsplus", &["-h"]) {
        eprintln!("skipping: hfsprogs missing");
        return;
    }
    let make: fn() -> Option<Img> = match tag {
        "j" => || blank("hfsj", 48, "mkfs.hfsplus", &["-J", "-v", "Ren"]),
        _ => || blank("hfsx", 48, "mkfs.hfsplus", &["-J", "-s", "-v", "Ren"]),
    };
    let _ = args;
    run_suite(&Harness {
        name,
        make,
        open_rw: hfsplus_open,
        check: hfsplus_check,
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

#[test]
fn hfsplus_journaled_rename_over() {
    hfsplus_case("hfsplus", "j", &[]);
}

#[test]
fn hfsx_rename_over() {
    hfsplus_case("hfsx", "x", &[]);
}

fn ufs_make() -> Option<Img> {
    let f = crate::ufs_util::fixture("e2")?;
    let p = f.path().with_extension("ren");
    std::fs::copy(f.path(), &p).ok()?;
    Some(Img(p))
}

fn ufs_open(path: &Path, writes: usize) -> Option<Box<dyn Engine>> {
    open_kind("ufs", path, writes)
}

fn ufs_ro(path: &Path) -> Box<dyn Engine> {
    let src = rawfscore::disk::FileSource::open(path.to_str().unwrap()).expect("open");
    fs_engine::open("ufs", Box::new(src), 0, false)
        .expect("ufs")
        .expect("open ro")
}

fn ufs_check(path: &Path, when: &str) {
    if path.extension().is_some_and(|e| e == "cut") {
        // A cut volume may hold what `fsck_ffs -p` repairs silently.
        crate::ufs_util::assert_preen_ok(path, when);
    } else {
        crate::ufs_util::assert_clean(path, when);
    }
}

#[test]
fn ufs_rename_over() {
    run_suite(&Harness {
        name: "ufs",
        make: ufs_make,
        open_rw: ufs_open,
        check: ufs_check,
        protect: true,
        xattr: None,
        dir_over_empty: false,
        cut_stride: 1,
        cut: true,
        noop_exact: true,
        recover: None,
        both_names: true,
        open_ro: Some(ufs_ro),
        export: Some(crate::ufs_util::export),
        copy: plain_copy,
        prep: None,
    });
}

fn apfs_make() -> Option<Img> {
    let s = crate::apfs_common::Scratch::new("ren", 96, &[])?;
    let p = s.path().with_extension("ren");
    std::fs::copy(s.path(), &p).ok()?;
    Some(Img(p))
}

fn apfs_open(path: &Path, writes: usize) -> Option<Box<dyn Engine>> {
    open_kind("apfs", path, writes)
}

fn apfs_ro(path: &Path) -> Box<dyn Engine> {
    let src = rawfscore::disk::FileSource::open(path.to_str().unwrap()).expect("open");
    fs_engine::open("apfs", Box::new(src), 0, false)
        .expect("apfs")
        .expect("open ro")
}

fn apfs_check(path: &Path, when: &str) {
    crate::apfs_common::fsck(path, when);
}

#[test]
fn apfs_rename_over() {
    run_suite(&Harness {
        name: "apfs",
        make: apfs_make,
        open_rw: apfs_open,
        check: apfs_check,
        protect: true,
        xattr: Some("user.t"),
        dir_over_empty: true,
        cut_stride: 1,
        cut: true,
        noop_exact: false,
        recover: None,
        both_names: false,
        open_ro: Some(apfs_ro),
        export: None,
        copy: plain_copy,
        prep: None,
    });
}

fn zfs_make() -> Option<Img> {
    let src = crate::zfs_common::fixture(&["zfs-w-default.img"])?;
    let p = std::env::temp_dir().join(format!("rawfs-ro-zfs-{}.img", std::process::id()));
    crate::zfs_common::copy_sparse(&src[0], &p);
    Some(Img(p))
}

fn zfs_prep(path: &Path) {
    let mut fs = open_kind("zfs", path, usize::MAX).expect("open");
    for e in fs.list("/").expect("list") {
        if e.name != "sub" {
            fs.delete(&format!("/{}", e.name), true)
                .expect("empty the fixture");
        }
    }
}

fn zfs_open(path: &Path, writes: usize) -> Option<Box<dyn Engine>> {
    open_kind("zfs", path, writes)
}

fn zfs_ro(path: &Path) -> Box<dyn Engine> {
    let src = rawfscore::disk::FileSource::open(path.to_str().unwrap()).expect("open");
    fs_engine::open("zfs", Box::new(src), 0, false)
        .expect("zfs")
        .expect("open ro")
}

/// zdb needs the pool alone in a folder.
fn zfs_check(path: &Path, when: &str) {
    let dir = path.with_extension("zdb");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    crate::zfs_common::copy_sparse(path, &dir.join("pool.img"));
    let r = crate::zfs_common::zdb_check(&dir, "rfwd");
    let _ = std::fs::remove_dir_all(&dir);
    match r {
        Some((ok, out)) => assert!(ok, "{when}: zdb rejects the pool\n{out}"),
        None => eprintln!("zdb missing: {when} not judged"),
    }
}

#[test]
fn zfs_rename_over() {
    run_suite(&Harness {
        name: "zfs",
        make: zfs_make,
        open_rw: zfs_open,
        check: zfs_check,
        protect: true,
        xattr: Some("user.t"),
        dir_over_empty: true,
        cut_stride: 1,
        cut: true,
        noop_exact: false,
        recover: None,
        both_names: false,
        open_ro: Some(zfs_ro),
        export: None,
        copy: crate::zfs_common::copy_sparse,
        prep: Some(zfs_prep),
    });
}
