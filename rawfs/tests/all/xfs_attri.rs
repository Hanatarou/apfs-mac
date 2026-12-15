//! Unfinished logged attribute operations (ATTRI items without their ATTRD):
//! the engine redoes them at recovery, as the kernel does at mount. The
//! images are made by mkfs.xfs; the intents are put into the log by the
//! engine (`log_items_without_effect`), which is the log of a crash between
//! the logging of an operation and its end. Judge: `xfs_repair -n`.
//! Skips when xfsprogs is missing.

use std::path::PathBuf;

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_xfs::{AttrIntent, XfsFs, encode_done, encode_item};

use crate::xfs_common::*;
use crate::xfs_extdev::{Set, judge, make, open};

const ROOT: u64 = 128;

type Model = Vec<(String, Vec<u8>)>;

/// A volume with an external log and the logged-attribute feature bit.
fn volume(name: &str, extra: &[&str], feature: bool) -> Option<Set> {
    let set = make(name, true, false, extra)?;
    if feature {
        let data = set.data.path().to_str().unwrap().to_string();
        // xfs_db needs the log device (-l) to write the superblock of a
        // volume with an external log, and it exits 0 when the write
        // verifier refuses, so the printed value is what proves the write.
        let log = set.log.as_ref().unwrap().path().to_str().unwrap().to_string();
        let (ok, text) = run(
            "xfs_db",
            &[
                "-x",
                "-l",
                &log,
                "-c",
                "sb 0",
                "-c",
                "write features_log_incompat 1",
                "-c",
                "print features_log_incompat",
                &data,
            ],
        );
        if !ok || !text.contains("features_log_incompat = 0x1") {
            eprintln!("skipping: xfs_db: {text}");
            return None;
        }
    }
    let (ok, text) = run(
        "xfs_repair",
        &[
            "-n",
            "-l",
            set.log.as_ref().unwrap().path().to_str().unwrap(),
            set.data.path().to_str().unwrap(),
        ],
    );
    if !ok {
        eprintln!("skipping: xfs_repair does not accept the image: {text}");
        return None;
    }
    Some(set)
}

fn rw(set: &Set) -> XfsFs {
    open(set.data.path(), Some(set.log.as_ref().unwrap().path()), usize::MAX).expect("open")
}

fn ino_of(fs: &XfsFs, p: &str) -> u64 {
    u64::from(fs.lookup(p).unwrap_or_else(|e| panic!("{p}: {e}")).inode)
}

fn item(id: u64, ino: u64, op: u8, name: &str, value: &[u8]) -> AttrIntent {
    AttrIntent {
        id,
        ino,
        igen: 0,
        op,
        ns: 0,
        name: name.as_bytes().to_vec(),
        new_name: Vec::new(),
        value: value.to_vec(),
        new_value: Vec::new(),
    }
}

fn log_one(fs: &mut XfsFs, it: &AttrIntent) {
    fs.log_items_without_effect(&[encode_item(it)]).expect("log the intent");
}

fn attrs(fs: &XfsFs, p: &str) -> Model {
    let mut v = fs.attributes(p).unwrap_or_else(|e| panic!("{p}: {e}"));
    v.sort();
    v
}

fn sorted(mut m: Model) -> Model {
    m.sort();
    m
}

/// (path, attribute count, size of each value): the four forms of fork.
const FILES: [(&str, usize, usize); 4] = [
    ("/sf", 1, 8),
    ("/lf", 30, 60),
    ("/nd", 160, 110),
    ("/rm", 2, 20_000),
];

fn prepare(fs: &mut XfsFs) -> Vec<(String, Model)> {
    let mut models = Vec::new();
    for (p, n, size) in FILES {
        let d = pattern(100, 1);
        fs.write_from(p, d.len() as u64, &mut &d[..]).unwrap();
        let mut m: Model = Vec::new();
        for k in 0..n {
            let v = pattern(size, k as u32 + 7);
            fs.set_attribute(p, &format!("user.a{k}"), Some(&v)).unwrap();
            m.push((format!("user.a{k}"), v));
        }
        models.push((p.to_string(), m));
    }
    models
}

/// The intents and the model they must produce on every file.
fn intents_for(ino: u64, id: u64, m: &mut Model) -> Vec<AttrIntent> {
    let mut out = Vec::new();
    // Set a new one.
    out.push(item(id, ino, 1, "new", b"NEW"));
    m.push(("user.new".into(), b"NEW".to_vec()));
    // Replace the first by a large value, which lives in remote blocks.
    let big = pattern(9000, 99);
    out.push(item(id + 1, ino, 3, "a0", &big));
    m.retain(|a| a.0 != "user.a0");
    m.push(("user.a0".into(), big));
    // Remove one that is there and one that is not.
    out.push(item(id + 2, ino, 2, "a1", b""));
    m.retain(|a| a.0 != "user.a1");
    out.push(item(id + 3, ino, 2, "ghost", b""));
    // An empty value.
    out.push(item(id + 4, ino, 1, "empty", b""));
    m.push(("user.empty".into(), Vec::new()));
    // Replace it by a small one (remote or large to local).
    out.push(item(id + 5, ino, 3, "a0", b"small"));
    m.retain(|a| a.0 != "user.a0");
    m.push(("user.a0".into(), b"small".to_vec()));
    out
}

fn judged(set: &Set, when: &str) {
    judge(
        (set.data.path(), Some(set.log.as_ref().unwrap().path()), None),
        when,
    );
}

#[test]
fn xfs_unfinished_attribute_intents_are_redone_in_every_fork_form() {
    let Some(set) = volume("ai1", &[], true) else {
        return;
    };
    let mut expect: Vec<(String, Model)> = Vec::new();
    {
        let mut fs = rw(&set);
        assert!(fs.write_refusal().is_none(), "{:?}", fs.write_refusal());
        let models = prepare(&mut fs);
        let mut id = 1000;
        for (p, mut m) in models {
            for it in intents_for(ino_of(&fs, &p), id, &mut m) {
                log_one(&mut fs, &it);
            }
            id += 100;
            expect.push((p, sorted(m)));
        }
        // One that is finished is not redone.
        let done_ino = ino_of(&fs, "/sf");
        log_one(&mut fs, &item(5000, done_ino, 1, "finished", b"x"));
        fs.log_items_without_effect(&[encode_done(5000)]).unwrap();
    }
    // The view of the dirty volume already shows the result.
    {
        let fs = rw(&set);
        for (p, m) in &expect {
            assert_eq!(&attrs(&fs, p), m, "{p}: the view of the dirty log");
        }
    }
    {
        let mut fs = rw(&set);
        fs.recover_log().expect("recovery");
        assert!(!fs.info().needs_journal_recovery);
        for (p, m) in &expect {
            assert_eq!(&attrs(&fs, p), m, "{p}: after recovery");
        }
    }
    judged(&set, "after redoing the intents");
    // Recovering again (or the same intents in a log again) changes nothing.
    {
        let mut fs = rw(&set);
        let ino = ino_of(&fs, "/lf");
        log_one(&mut fs, &item(9000, ino, 1, "new", b"NEW"));
    }
    {
        let mut fs = rw(&set);
        fs.recover_log().unwrap();
        let (p, m) = &expect[1];
        assert_eq!(&attrs(&fs, p), m);
    }
    judged(&set, "after the repeated intent");
}

#[test]
fn xfs_attribute_intents_survive_a_power_cut_during_recovery() {
    let Some(set) = volume("ai2", &[], true) else {
        return;
    };
    let mut expect = Vec::new();
    {
        let mut fs = rw(&set);
        let models = prepare(&mut fs);
        let mut id = 1000;
        for (p, mut m) in models {
            for it in intents_for(ino_of(&fs, &p), id, &mut m) {
                log_one(&mut fs, &it);
            }
            id += 100;
            expect.push((p, sorted(m)));
        }
    }
    let log = set.log.as_ref().unwrap();
    let (wd, wl): (PathBuf, PathBuf) = (
        set.data.path().with_extension("cut"),
        log.path().with_extension("cut"),
    );
    let mut cut = 0;
    loop {
        std::fs::copy(set.data.path(), &wd).unwrap();
        std::fs::copy(log.path(), &wl).unwrap();
        let done = match open(&wd, Some(&wl), cut) {
            Ok(mut fs) => fs.recover_log().is_ok(),
            Err(_) => false,
        };
        let when = format!("cut after {cut} writes");
        {
            let mut fs = open(&wd, Some(&wl), usize::MAX).expect("reopen");
            fs.recover_log().unwrap_or_else(|e| panic!("{when}: recovery: {e}"));
            for (p, m) in &expect {
                assert_eq!(&attrs(&fs, p), m, "{when}: {p}");
            }
        }
        judge((&wd, Some(&wl), None), &when);
        if done {
            break;
        }
        cut += 1;
        assert!(cut < 2000, "recovery never completes");
    }
    let _ = std::fs::remove_file(&wd);
    let _ = std::fs::remove_file(&wl);
}

#[test]
fn xfs_attribute_intents_without_the_log_feature_are_refused() {
    let Some(set) = volume("ai3", &[], false) else {
        return;
    };
    {
        let mut fs = rw(&set);
        let d = pattern(10, 1);
        fs.write_from("/f", 10, &mut &d[..]).unwrap();
        let ino = ino_of(&fs, "/f");
        log_one(&mut fs, &item(1, ino, 1, "a", b"b"));
    }
    // The kernel's validation fails on a volume that does not log
    // attributes (xfs_attri_validate): nothing is applied, nothing guessed.
    let fs = rw(&set);
    assert!(fs.write_refusal().is_some());
    assert!(attrs(&fs, "/f").is_empty());
}

/// What xfs_db prints of the attribute fork of an inode: the `a.` lines (the
/// fork itself) and its format. The rest of the inode core (`v3.lsn` and the
/// `v3.crc` that covers it) changes with every logged change, as in the
/// kernel, so a rename there and back never restores it.
fn fork(data: &str, ino: u64) -> String {
    let text = run("xfs_db", &["-r", "-c", &format!("inode {ino}"), "-c", "print", data]).1;
    text.lines()
        .filter(|l| l.starts_with("a.") || l.starts_with("core.aformat") || l.starts_with("core.forkoff"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn xfs_parent_pointer_intents_are_redone() {
    let Some(set) = volume("ai4", &["-n", "parent=1"], false) else {
        return;
    };
    let ino = {
        let mut fs = rw(&set);
        let d = pattern(10, 1);
        fs.write_from("/f", 10, &mut &d[..]).unwrap();
        ino_of(&fs, "/f")
    };
    let data = set.data.path().to_str().unwrap().to_string();
    let get = |what: &str| {
        let (_, t) = run(
            "xfs_db",
            &["-r", "-c", &format!("inode {what}"), "-c", "print core.gen", &data],
        );
        t.split('=')
            .nth(1)
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(0)
    };
    let (root_gen, f_gen) = (get(&ROOT.to_string()), get(&ino.to_string()));
    let before = fork(&data, ino);
    assert!(before.contains("a.sfattr.list[0].parent = 1"), "no pointer to compare: {before}");
    let rec = |g: u32| {
        let mut r = ROOT.to_be_bytes().to_vec();
        r.extend_from_slice(&g.to_be_bytes());
        r
    };
    let rename = |old: &str, new: &str, id: u64| AttrIntent {
        id,
        ino,
        igen: f_gen,
        op: 6,
        ns: 8,
        name: old.as_bytes().to_vec(),
        new_name: new.as_bytes().to_vec(),
        value: rec(root_gen),
        new_value: rec(root_gen),
    };
    {
        let mut fs = rw(&set);
        log_one(&mut fs, &rename("f", "g", 1));
    }
    {
        let mut fs = rw(&set);
        fs.recover_log().expect("recovery");
    }
    let after = fork(&data, ino);
    assert_ne!(before, after, "the pointer was not renamed");
    // And back: the volume is consistent again.
    {
        let mut fs = rw(&set);
        log_one(&mut fs, &rename("g", "f", 2));
    }
    {
        let mut fs = rw(&set);
        fs.recover_log().expect("recovery");
    }
    assert_eq!(fork(&data, ino), before, "the pointer did not come back");
    judged(&set, "after the pointer went back");
}
