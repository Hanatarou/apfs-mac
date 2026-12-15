//! Images for the Linux kernel judge (tools/judge_xfs.sh) and the read-back
//! of what the kernel did to them.
//!
//! `RAWFS_XFS_JUDGE=prepare cargo test --test all xfs_judge_prepare` writes
//! into fixtures/xfs-judge/:
//!   NAME.img + NAME.manifest        written by the engine, log clean
//!   NAME-cut.img + .manifest        last change committed in the log but
//!                                   not written in place (the kernel must
//!                                   replay it: the manifest is the new state)
//!   NAME-torn.img + .manifest       the same with the last log sector lost
//!                                   (the kernel must discard it: old state)
//! The VM script mounts each image, compares with the manifest, runs
//! xfs_repair -n, lets the kernel write more to NAME.img and records its
//! view in NAME.after.manifest; `xfs_judge_readback` then checks that the
//! engine reads the kernel's work and can write again.

use std::path::{Path, PathBuf};

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_xfs::XfsFs;

use crate::xfs_common::*;

fn judge_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("xfs-judge")
}

fn write(fs: &mut dyn Engine, path: &str, data: &[u8]) {
    let mut r = data;
    fs.write_from(path, data.len() as u64, &mut r)
        .unwrap_or_else(|e| panic!("write {path}: {e}"));
}

fn save_manifest(fs: &XfsFs, path: &Path) {
    let m = manifest_of(fs);
    let mut text = String::new();
    for l in m.values() {
        text.push_str(l);
        text.push('\n');
    }
    std::fs::write(path, text).unwrap();
}

/// Every layout the writer produces, through the engine only.
fn populate(fs: &mut XfsFs) {
    for n in [0usize, 1, 511, 4095, 4096, 4097, 65536, 1_000_000] {
        write(
            fs,
            &format!("/sizes/len-{n}").replace("/sizes/", "/"),
            &pattern(n, n as u32),
        );
    }
    fs.make_dir("/sizes").unwrap();
    for n in [0usize, 1, 511, 4095, 4096, 4097, 65536, 1_000_000] {
        fs.rename(&format!("/len-{n}"), &format!("/sizes/len-{n}"))
            .unwrap();
    }
    // Fragmented free space, then a file that fills the holes: many
    // extents (a B-tree data fork).
    fs.make_dir("/frag").unwrap();
    for k in 0..600 {
        write(fs, &format!("/frag/p{k}"), &pattern(4096, k));
    }
    for k in (0..600).step_by(2) {
        fs.delete(&format!("/frag/p{k}"), false).unwrap();
    }
    write(fs, "/frag/filler.bin", &pattern(300 * 4096 + 1234, 77));
    // Directories of every form.
    for (d, n, long) in [
        ("sf", 3, false),
        ("block", 30, false),
        ("leaf", 300, true),
        ("node", 1200, true),
    ] {
        let dir = format!("/dirs/{d}");
        if d == "sf" {
            fs.make_dir("/dirs").unwrap();
        }
        fs.make_dir(&dir).unwrap();
        for i in 0..n {
            let name = if long {
                format!("entry-{i:06}-{}", "n".repeat(i % 60))
            } else {
                format!("f{i}")
            };
            write(fs, &format!("{dir}/{name}"), i.to_string().as_bytes());
        }
    }
    for i in (0..300).step_by(7) {
        fs.delete(
            &format!("/dirs/leaf/entry-{i:06}-{}", "n".repeat(i % 60)),
            false,
        )
        .unwrap();
    }
    let mut d = String::from("/deep");
    fs.make_dir(&d).unwrap();
    for i in 0..20 {
        d = format!("{d}/level{i}");
        fs.make_dir(&d).unwrap();
    }
    write(fs, &format!("{d}/bottom.txt"), b"deep\n");
    // Links.
    write(fs, "/hard1", b"two names\n");
    fs.make_dir("/links").unwrap();
    fs.hard_link("/hard1", "/links/hard2").unwrap();
    fs.symlink("/sym-short", "sizes/len-1").unwrap();
    fs.symlink("/sym-long", &format!("/{}", "d".repeat(599)))
        .unwrap();
    fs.symlink("/sym-max", &"x".repeat(1023)).unwrap();
    // Attributes of every form.
    fs.make_dir("/xattr").unwrap();
    for n in ["sf", "leaf", "node", "remote", "ns"] {
        write(fs, &format!("/xattr/{n}"), n.as_bytes());
    }
    fs.set_attribute("/xattr/sf", "user.a", Some(b"1")).unwrap();
    fs.set_attribute("/xattr/sf", "user.bb", Some(b"two"))
        .unwrap();
    for i in 0..40u32 {
        fs.set_attribute(
            "/xattr/leaf",
            &format!("user.attr{i:03}"),
            Some(&pattern(50, i)),
        )
        .unwrap();
    }
    for i in 0..400u32 {
        fs.set_attribute(
            "/xattr/node",
            &format!("user.many{i:05}"),
            Some(&pattern(20 + i as usize % 30, i)),
        )
        .unwrap();
    }
    fs.set_attribute("/xattr/remote", "user.big", Some(&pattern(5000, 1)))
        .unwrap();
    fs.set_attribute("/xattr/remote", "user.huge", Some(&pattern(60000, 2)))
        .unwrap();
    fs.set_attribute("/xattr/remote", "user.tiny", Some(b"t"))
        .unwrap();
    fs.set_attribute("/xattr/ns", "trusted.t", Some(b"trusted value"))
        .unwrap();
    fs.set_attribute("/xattr/ns", "security.s", Some(b"security value"))
        .unwrap();
    fs.set_attribute("/dirs/sf", "user.ondir", Some(b"folder attr"))
        .unwrap();
    fs.set_owner("/hard1", 1000, 1001).unwrap();
    fs.set_permissions("/hard1", 0o4755).unwrap();
    fs.set_protection("/sizes/len-1", true, false).unwrap();
    fs.set_protection("/sizes/len-511", false, true).unwrap();
    // Moves and replacements.
    fs.rename_over("/dirs/block/f1", "/dirs/block/f2").unwrap();
    fs.rename("/deep/level0/level1", "/dirs/moved-tree")
        .unwrap();
    fs.make_dir("/cut").unwrap();
}

/// Copies `src` and leaves `op` committed in the log but not written in
/// place. Returns the cut image.
fn committed_not_written(
    src: &Img,
    ext: &str,
    op: &dyn Fn(&mut XfsFs),
    visible: &dyn Fn(&XfsFs) -> bool,
) -> Img {
    for cut in 0..400 {
        let copy = src.copy_to(ext);
        {
            let mut fs = open_cut(copy.path(), cut);
            op(&mut fs);
        }
        let fs = copy.open_ro();
        if fs.needs_recovery() && visible(&fs) {
            // The overlay shows the change: the transaction is complete.
            return copy;
        }
    }
    panic!("no cut point leaves a committed transaction");
}

/// Log area of the image: (byte offset, length).
fn log_area(b: &[u8]) -> (usize, usize) {
    let be32 = |o: usize| u32::from_be_bytes(b[o..o + 4].try_into().unwrap()) as usize;
    let bs = be32(4);
    let agblocks = be32(84);
    let agblklog = b[124];
    let logstart = u64::from_be_bytes(b[48..56].try_into().unwrap()) as usize;
    let (ag, agb) = (logstart >> agblklog, logstart & ((1 << agblklog) - 1));
    ((ag * agblocks + agb) * bs, be32(96) * bs)
}

fn prepare_one(name: &str, args: &[&str]) {
    let dir = judge_dir();
    let Some(img) = Img::new(&format!("judge-{name}"), 160, args) else {
        return;
    };
    {
        let mut fs = img.open_rw();
        populate(&mut fs);
    }
    repair_ok(img.path(), name);
    // The cut images start from this state.
    let new_file = pattern(150_000, 4242);
    let op_write = |fs: &mut XfsFs| {
        let mut r = &new_file[..];
        let _ = fs.write_from("/cut/new-file", new_file.len() as u64, &mut r);
    };
    let old_state = manifest_of(&img.open_ro());
    let cut = committed_not_written(&img, "cutimg", &op_write, &|fs| {
        fs.lookup("/cut/new-file").is_ok()
    });
    let new_state = {
        let full = img.copy_to("full");
        op_write(&mut full.open_rw());
        manifest_of(&full.open_ro())
    };
    // The torn copy: the last sector the log record wrote is lost.
    let before = img.bytes();
    let mut torn = cut.bytes();
    let (lo, ll) = log_area(&torn);
    let last = (lo..lo + ll)
        .step_by(512)
        .filter(|&o| torn[o..o + 512] != before[o..o + 512])
        .collect::<Vec<_>>();
    // The unmount record was not written; the record before it is the
    // transaction: drop its last sector.
    let lost = *last.last().expect("log changed");
    torn[lost..lost + 512].copy_from_slice(&before[lost..lost + 512]);
    // In place nothing was written either.
    let write_out = |p: &Path, m: &std::collections::BTreeMap<String, String>| {
        let mut text = String::new();
        for l in m.values() {
            text.push_str(l);
            text.push('\n');
        }
        std::fs::write(p, text).unwrap();
    };
    std::fs::copy(img.path(), dir.join(format!("{name}.img"))).unwrap();
    save_manifest(&img.open_ro(), &dir.join(format!("{name}.manifest")));
    std::fs::copy(cut.path(), dir.join(format!("{name}-cut.img"))).unwrap();
    write_out(&dir.join(format!("{name}-cut.manifest")), &new_state);
    std::fs::write(dir.join(format!("{name}-torn.img")), &torn).unwrap();
    write_out(&dir.join(format!("{name}-torn.manifest")), &old_state);
    eprintln!("prepared {name}");
}

#[test]
fn xfs_judge_prepare() {
    if std::env::var("RAWFS_XFS_JUDGE").as_deref() != Ok("prepare") {
        eprintln!("skipping: set RAWFS_XFS_JUDGE=prepare to build the kernel judge images");
        return;
    }
    if !have_repair() {
        return;
    }
    let dir = judge_dir();
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (name, args) in crate::xfs_roundtrip::LAYOUTS {
        prepare_one(name, args);
    }
}

/// After tools/judge_xfs.sh: the engine reads what the kernel wrote, and
/// writes on top of it.
#[test]
fn xfs_judge_readback() {
    let dir = judge_dir();
    let mut done = 0;
    for (name, _) in crate::xfs_roundtrip::LAYOUTS {
        let after = dir.join(format!("{name}.after.manifest"));
        let Some(want) = read_manifest(&after) else {
            continue;
        };
        if !dir.join(format!("{name}.img")).exists() {
            eprintln!("skipping {name}: judge image missing (RAWFS_XFS_JUDGE=prepare)");
            continue;
        }
        let img = Img(dir.join(format!("{name}.img")).with_extension("readback"));
        std::fs::copy(dir.join(format!("{name}.img")), img.path()).unwrap();
        let fs = img.open_ro();
        assert!(fs.warnings().is_empty(), "{name}: {:?}", fs.warnings());
        same_manifest(
            &manifest_of(&fs),
            &want,
            &format!("{name} after the kernel"),
        );
        drop(fs);
        {
            let mut fs = img.open_rw();
            assert!(fs.writable(), "{name}: {:?}", fs.write_refusal());
            write(&mut fs, "/kernel-added/engine-again", b"after the kernel");
            fs.delete("/kernel-added", true).unwrap();
            write(&mut fs, "/engine-again", &pattern(300_000, 5));
        }
        repair_ok(
            img.path(),
            &format!("{name}: engine writes after the kernel"),
        );
        done += 1;
    }
    if done == 0 {
        eprintln!("skipping: no kernel results in fixtures/xfs-judge (tools/judge_xfs.sh)");
    }
}
