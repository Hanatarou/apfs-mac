//! Logs of a few blocks: the log writer scales its records to the log, so
//! head and tail wrap many times, with the record headers and cycle
//! numbers right. mkfs.xfs makes no log under 512 blocks, so the images are
//! made with an external log and the superblock's `logblocks` is cut with
//! xfs_db. Operations that do not fit a tiny log are refused before
//! anything is written; the judge (`xfs_repair -n`) must stay clean either
//! way.

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::xfs_common::*;
use crate::xfs_extdev::{judge, make, open};

fn run_one(blocks: u32, v4: bool) {
    let extra: Vec<&str> = if v4 {
        vec!["-m", "crc=0", "-d", "agcount=1"]
    } else {
        vec!["-d", "agcount=1"]
    };
    let name = format!("tl{blocks}{}", if v4 { "v4" } else { "v5" });
    let Some(set) = make(&name, true, false, &extra) else {
        return;
    };
    let data = set.data.path().to_str().unwrap().to_string();
    let (ok, text) = run(
        "xfs_db",
        &["-x", "-c", "sb 0", "-c", &format!("write logblocks {blocks}"), &data],
    );
    if !ok {
        eprintln!("skipping: xfs_db: {text}");
        return;
    }
    let log = set.log.as_ref().unwrap().path();
    // The judge must accept the cut image itself, or there is nothing to test.
    let (ok, text) = run("xfs_repair", &["-n", "-l", log.to_str().unwrap(), &data]);
    if !ok {
        eprintln!("skipping {blocks} blocks: xfs_repair does not accept the image: {text}");
        return;
    }
    let mut done = 0;
    {
        let mut fs = open(set.data.path(), Some(log), usize::MAX).expect("open");
        if fs.write_refusal().is_some() {
            // A clean refusal is an acceptable answer for the smallest logs.
            eprintln!("{blocks} blocks: refused: {:?}", fs.write_refusal());
            drop(fs);
            judge((set.data.path(), Some(log), None), "after the refusal");
            return;
        }
        for k in 0..60u32 {
            let p = format!("/f{}", k % 7);
            let d = pattern(((u64::from(k) * 997) % 9000 + 1) as usize, k);
            if fs.write_from(&p, d.len() as u64, &mut &d[..]).is_ok() {
                done += 1;
            }
            if k % 5 == 4 {
                let _ = fs.delete(&format!("/f{}", (k + 3) % 7), false);
            }
        }
        let _ = fs.make_dir("/d");
    }
    judge((set.data.path(), Some(log), None), "after writes through the tiny log");
    assert!(done > 0, "{blocks} blocks: not one write got through");
    // The last contents read back.
    let fs = open(set.data.path(), Some(log), usize::MAX).expect("reopen");
    for k in 0..7 {
        let _ = fs.read_file_all(&format!("/f{k}"), 1 << 20);
    }
}

#[test]
fn xfs_tiny_logs_v5() {
    if !have_repair() {
        return;
    }
    for blocks in [1, 2, 3, 8, 32, 63] {
        run_one(blocks, false);
    }
}

#[test]
fn xfs_tiny_logs_v4() {
    if !have_repair() {
        return;
    }
    for blocks in [1, 2, 8, 63] {
        run_one(blocks, true);
    }
}
