//! A rename or move onto a taken name, through `App` and `Task`, on real
//! ext4 and btrfs images: Replace, Keep both, Skip, Cancel, "do the same for
//! the next conflicts", and the refusals that are never asked. e2fsck and
//! `btrfs check` are the judges.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use rawfscore::App;
use rawfscore::app::conflict::{ConflictAnswer as A, Headless, Reply};
use rawfscore::app::{Progress, TaskOp};
use rawfscore::disk::FileSource;
use rawfscore::fs_btrfs::BtrfsFs;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
}

struct Work(PathBuf);

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn body(tag: &str, n: usize) -> Vec<u8> {
    tag.repeat(n).into_bytes()
}

/// The tree every test starts from:
/// /s1 /s2 /s3 /s4 (sources, root), /dest/{s1,s2,s4(folder),s3.txt...},
/// /fdir (folder, empty), /dest/fdir (folder, not empty), /dest/ff (file).
fn make_tree(base: &Path) {
    let t = base.join("tree");
    std::fs::create_dir_all(t.join("dest/s4/inner")).unwrap();
    std::fs::create_dir_all(t.join("dest/fdir/x")).unwrap();
    std::fs::create_dir_all(t.join("fdir")).unwrap();
    std::fs::create_dir_all(t.join("efolder")).unwrap();
    for (n, tag) in [("s1.txt", "one"), ("s2.txt", "two"), ("s3.txt", "three")] {
        std::fs::write(t.join(n), body(tag, 3000)).unwrap();
    }
    std::fs::write(t.join("s4"), b"file named like a folder").unwrap();
    std::fs::write(t.join("dest/s1.txt"), body("OLD1", 100)).unwrap();
    std::fs::write(t.join("dest/s2.txt"), body("OLD2", 100)).unwrap();
    std::fs::write(t.join("dest/s2 (2).txt"), body("TAKEN", 10)).unwrap();
    std::fs::write(t.join("dest/ff"), b"a file").unwrap();
    std::fs::write(t.join("ff"), b"another file").unwrap();
    std::fs::write(t.join("dest/locked.txt"), b"locked").unwrap();
    std::fs::write(t.join("locked.txt"), b"mover").unwrap();
}

fn image_ext4(base: &Path) -> Option<PathBuf> {
    if !have("mkfs.ext4") || !have("e2fsck") {
        eprintln!("skipping: e2fsprogs not installed");
        return None;
    }
    make_tree(base);
    let image = base.join("c.img");
    std::fs::File::create(&image)
        .and_then(|f| f.set_len(16 << 20))
        .unwrap();
    let ok = Command::new("mkfs.ext4")
        .args(["-q", "-F", "-d"])
        .arg(base.join("tree"))
        .arg(&image)
        .status()
        .unwrap()
        .success();
    assert!(ok, "mkfs.ext4");
    let mut fs = Ext4Fs::open(
        Box::new(FileSource::open_rw(image.to_str().unwrap()).unwrap()),
        0,
        &OpenOptions {
            allow_dirty: false,
            writable: true,
        },
    )
    .unwrap();
    fs.set_protection("/dest/locked.txt", true, false).unwrap();
    Some(image)
}

fn image_btrfs(base: &Path) -> Option<PathBuf> {
    if !have("mkfs.btrfs") || !have("btrfs") {
        eprintln!("skipping: btrfs-progs not installed");
        return None;
    }
    make_tree(base);
    let image = base.join("c.img");
    std::fs::File::create(&image)
        .and_then(|f| f.set_len(300 << 20))
        .unwrap();
    let ok = Command::new("mkfs.btrfs")
        .args(["-q", "-f", "-r"])
        .arg(base.join("tree"))
        .arg(&image)
        .status()
        .unwrap()
        .success();
    assert!(ok, "mkfs.btrfs");
    let mut fs = BtrfsFs::open_with_opts(
        Box::new(FileSource::open_rw(image.to_str().unwrap()).unwrap()),
        0,
        &rawfscore::fs_btrfs::OpenOptions { writable: true },
    )
    .unwrap();
    fs.set_protection("/dest/locked.txt", true, false).unwrap();
    Some(image)
}

/// The volume, read back after the app let go of it.
trait Back {
    fn text(&self, path: &str) -> Option<Vec<u8>>;
    fn has(&self, path: &str) -> bool;
}

impl<T: FileSystem> Back for T {
    fn text(&self, path: &str) -> Option<Vec<u8>> {
        self.read_file_all(path, 1 << 24).ok()
    }
    fn has(&self, path: &str) -> bool {
        self.lookup(path).is_ok()
    }
}

struct Run {
    status: String,
    errors: usize,
    log: Vec<String>,
    asked: Vec<String>,
}

/// Moves `names` of "/" into `folder` with `resolver` (None: no resolver).
fn move_many(image: &Path, names: &[&str], folder: &str, replies: Option<Vec<Reply>>) -> Run {
    let mut app = App::default();
    app.source_path = image.to_string_lossy().into_owned();
    app.write_mode = true;
    app.open_source();
    assert!(app.entries.iter().any(|e| e.name == "s1.txt"), "listed");
    app.selected = app.entries.iter().position(|e| e.name == names[0]);
    let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
    let mut task = app
        .begin_task(TaskOp::MoveMany {
            names,
            folder: folder.to_string(),
        })
        .expect("the task starts");
    let shared = Arc::new(Mutex::new(Headless::new(
        replies.clone().unwrap_or_default(),
    )));
    if replies.is_some() {
        task.set_resolver(Box::new(shared.clone()));
    }
    task.run(&Progress::default());
    app.end_task(task, false);
    let errors = app
        .log
        .iter()
        .filter(|(k, _)| matches!(k, rawfscore::app::LogKind::Err))
        .count();
    let log = app.log.iter().map(|(_, l)| l.clone()).collect();
    let status = app.status.clone();
    let asked = shared.lock().unwrap().asked.clone();
    Run {
        status,
        errors,
        log,
        asked,
    }
}

fn rename_one(image: &Path, name: &str, to: &str, replies: Option<Vec<Reply>>) -> Run {
    let mut app = App::default();
    app.source_path = image.to_string_lossy().into_owned();
    app.write_mode = true;
    app.open_source();
    app.selected = app.entries.iter().position(|e| e.name == name);
    assert!(app.selected.is_some(), "{name} is listed");
    let mut task = app
        .begin_task(TaskOp::Rename(to.to_string()))
        .expect("the task starts");
    let shared = Arc::new(Mutex::new(Headless::new(
        replies.clone().unwrap_or_default(),
    )));
    if replies.is_some() {
        task.set_resolver(Box::new(shared.clone()));
    }
    task.run(&Progress::default());
    app.end_task(task, false);
    let errors = app
        .log
        .iter()
        .filter(|(k, _)| matches!(k, rawfscore::app::LogKind::Err))
        .count();
    Run {
        status: app.status.clone(),
        errors,
        log: app.log.iter().map(|(_, l)| l.clone()).collect(),
        asked: shared.lock().unwrap().asked.clone(),
    }
}

fn once(a: A) -> Reply {
    Reply::once(a)
}

/// Every scenario, on one format: `open` reads the image back, `check` is
/// the official checker.
fn scenarios(
    name: &str,
    make: fn(&Path) -> Option<PathBuf>,
    open: fn(&Path) -> Box<dyn BackDyn>,
    check: fn(&Path, &str),
) {
    let fresh = |tag: &str| -> Option<(Work, PathBuf)> {
        let base =
            std::env::temp_dir().join(format!("rawfs-conf-{name}-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let w = Work(base.clone());
        let image = make(&base)?;
        Some((w, image))
    };

    // Replace one, keep both of another, no conflict for the third.
    let Some((_w, img)) = fresh("mix") else {
        return;
    };
    let r = move_many(
        &img,
        &["s1.txt", "s2.txt", "s3.txt"],
        "/dest",
        Some(vec![once(A::Replace), once(A::KeepBoth)]),
    );
    assert_eq!(r.errors, 0, "{name}: {:?}", r.log);
    assert_eq!(r.asked, ["s1.txt in /dest", "s2.txt in /dest"]);
    check(&img, &format!("{name}: mix"));
    let v = open(&img);
    assert_eq!(v.text("/dest/s1.txt"), Some(body("one", 3000)), "replaced");
    assert!(!v.has("/s1.txt"));
    // "s2 (2).txt" was taken: the free name is (3).
    assert_eq!(v.text("/dest/s2.txt"), Some(body("OLD2", 100)), "kept");
    assert_eq!(
        v.text("/dest/s2 (2).txt"),
        Some(body("TAKEN", 10)),
        "untouched"
    );
    assert_eq!(
        v.text("/dest/s2 (3).txt"),
        Some(body("two", 3000)),
        "both kept"
    );
    assert!(!v.has("/s2.txt"));
    assert_eq!(
        v.text("/dest/s3.txt"),
        Some(body("three", 3000)),
        "free name"
    );
    assert!(
        r.log
            .iter()
            .any(|l| l.contains("Replaced") || l.contains("dest/s1.txt"))
    );
    drop(v);

    // "Do the same for the next conflicts": one question, both replaced.
    let Some((_w, img)) = fresh("always") else {
        return;
    };
    let r = move_many(
        &img,
        &["s1.txt", "s2.txt", "s3.txt"],
        "/dest",
        Some(vec![Reply::always(A::Replace)]),
    );
    assert_eq!(r.errors, 0, "{name}: {:?}", r.log);
    assert_eq!(r.asked, ["s1.txt in /dest"], "asked once");
    check(&img, &format!("{name}: always"));
    let v = open(&img);
    assert_eq!(v.text("/dest/s1.txt"), Some(body("one", 3000)));
    assert_eq!(v.text("/dest/s2.txt"), Some(body("two", 3000)));
    assert_eq!(v.text("/dest/s3.txt"), Some(body("three", 3000)));
    drop(v);

    // Skip leaves the entry; the batch goes on.
    let Some((_w, img)) = fresh("skip") else {
        return;
    };
    let r = move_many(
        &img,
        &["s1.txt", "s2.txt", "s3.txt"],
        "/dest",
        Some(vec![Reply::always(A::Skip)]),
    );
    assert_eq!(r.errors, 0, "{name}: {:?}", r.log);
    check(&img, &format!("{name}: skip"));
    let v = open(&img);
    assert_eq!(v.text("/s1.txt"), Some(body("one", 3000)), "left in place");
    assert_eq!(v.text("/s2.txt"), Some(body("two", 3000)));
    assert_eq!(v.text("/dest/s1.txt"), Some(body("OLD1", 100)));
    assert_eq!(
        v.text("/dest/s3.txt"),
        Some(body("three", 3000)),
        "the rest moved"
    );
    drop(v);

    // Cancel stops the batch; what was done stays done.
    let Some((_w, img)) = fresh("cancel") else {
        return;
    };
    let r = move_many(
        &img,
        &["s3.txt", "s1.txt", "s2.txt"],
        "/dest",
        Some(vec![once(A::Cancel)]),
    );
    assert_eq!(r.errors, 0, "{name}: {:?}", r.log);
    assert_eq!(r.asked, ["s1.txt in /dest"]);
    check(&img, &format!("{name}: cancel"));
    let v = open(&img);
    assert_eq!(
        v.text("/dest/s3.txt"),
        Some(body("three", 3000)),
        "done before"
    );
    assert_eq!(v.text("/s1.txt"), Some(body("one", 3000)), "cancelled");
    assert_eq!(v.text("/s2.txt"), Some(body("two", 3000)), "never reached");
    assert_eq!(v.text("/dest/s1.txt"), Some(body("OLD1", 100)));
    drop(v);

    // A refusal of one entry does not stop the batch: the next one is
    // handled (here it is a conflict, so it is asked).
    {
        let Some((_w, img)) = fresh("continue") else {
            return;
        };
        let r = move_many(&img, &["fdir", "ff"], "/dest", Some(vec![once(A::Replace)]));
        assert_eq!(r.errors, 1, "{name} continue: {:?}", r.log);
        assert_eq!(r.asked, ["ff in /dest"], "{name} continue");
        check(&img, &format!("{name}: continue after a refusal"));
    }

    // Never asked: file over folder, folder over file, folder over folder,
    // immutable destination. Each stops the batch with a refusal.
    for (what, names, needle) in [
        (
            "file over folder",
            vec!["s4"],
            "file cannot replace a folder",
        ),
        ("folder over file", vec!["fdir"], "not empty"),
        ("immutable", vec!["locked.txt"], "immutable"),
    ] {
        let Some((_w, img)) = fresh("refuse") else {
            return;
        };
        let r = move_many(&img, &names, "/dest", Some(vec![once(A::Replace)]));
        assert_eq!(r.errors, 1, "{name} {what}: {:?}", r.log);
        assert!(
            r.log.iter().any(|l| l.contains(needle)),
            "{name} {what}: {:?}",
            r.log
        );
        assert!(r.asked.is_empty(), "{name} {what}: asked {:?}", r.asked);
        check(&img, &format!("{name}: {what}"));
        let v = open(&img);
        assert_eq!(v.text("/dest/locked.txt"), Some(b"locked".to_vec()));
        assert!(v.has("/s4") || what != "file over folder");
    }

    // A folder over a file with the same name, and over a folder.
    let Some((_w, img)) = fresh("folders") else {
        return;
    };
    let r = move_many(&img, &["efolder"], "/dest", Some(vec![]));
    assert_eq!(r.errors, 0, "{name}: {:?}", r.log);
    let r = move_many(&img, &["fdir"], "/dest", Some(vec![]));
    assert_eq!(r.errors, 1, "{name}: {:?}", r.log);
    assert!(r.log.iter().any(|l| l.contains("not empty")), "{:?}", r.log);
    assert!(r.asked.is_empty());
    check(&img, &format!("{name}: folders"));

    // Without a resolver a taken name is a refusal and nothing moves.
    let Some((_w, img)) = fresh("noresolver") else {
        return;
    };
    let r = move_many(&img, &["s3.txt", "s1.txt"], "/dest", None);
    assert_eq!(r.errors, 1, "{name}: {:?}", r.log);
    assert!(
        r.log.iter().any(|l| l.contains("already exists")),
        "{:?}",
        r.log
    );
    check(&img, &format!("{name}: no resolver"));
    let v = open(&img);
    assert_eq!(
        v.text("/dest/s3.txt"),
        Some(body("three", 3000)),
        "done before"
    );
    assert_eq!(v.text("/s1.txt"), Some(body("one", 3000)), "refused");
    drop(v);

    // A typed destination that is a folder receives the entry (no
    // question when the name is free), and asks when the name is taken.
    let Some((_w, img)) = fresh("typed") else {
        return;
    };
    let r = rename_one(&img, "s3.txt", "dest", Some(vec![]));
    assert_eq!(r.errors, 0, "{name}: {:?} {}", r.log, r.status);
    assert!(r.asked.is_empty());
    let r = rename_one(&img, "s1.txt", "/dest", Some(vec![once(A::KeepBoth)]));
    assert_eq!(r.errors, 0, "{name}: {:?}", r.log);
    assert_eq!(r.asked, ["s1.txt in /dest"]);
    let r = rename_one(&img, "s2.txt", "dest/s2.txt", Some(vec![once(A::Replace)]));
    assert_eq!(r.errors, 0, "{name}: {:?}", r.log);
    let r = rename_one(&img, "ff", "dest/ff", Some(vec![once(A::Skip)]));
    assert_eq!(r.errors, 0, "{name}: {:?}", r.log);
    let r = rename_one(
        &img,
        "locked.txt",
        "dest/locked.txt",
        Some(vec![once(A::Replace)]),
    );
    assert_eq!(r.errors, 1, "{name}: {:?}", r.log);
    check(&img, &format!("{name}: typed"));
    let v = open(&img);
    assert_eq!(v.text("/dest/s3.txt"), Some(body("three", 3000)));
    assert_eq!(v.text("/dest/s1 (2).txt"), Some(body("one", 3000)));
    assert_eq!(v.text("/dest/s1.txt"), Some(body("OLD1", 100)));
    assert_eq!(v.text("/dest/s2.txt"), Some(body("two", 3000)));
    assert_eq!(v.text("/ff"), Some(b"another file".to_vec()), "skipped");
    assert_eq!(v.text("/dest/locked.txt"), Some(b"locked".to_vec()));
    assert!(v.has("/locked.txt"));
}

/// What the scenarios read back (object safe).
trait BackDyn {
    fn text(&self, path: &str) -> Option<Vec<u8>>;
    fn has(&self, path: &str) -> bool;
}

impl<T: Back> BackDyn for T {
    fn text(&self, path: &str) -> Option<Vec<u8>> {
        Back::text(self, path)
    }
    fn has(&self, path: &str) -> bool {
        Back::has(self, path)
    }
}

fn ext4_back(image: &Path) -> Box<dyn BackDyn> {
    Box::new(
        Ext4Fs::open(
            Box::new(FileSource::open(image.to_str().unwrap()).unwrap()),
            0,
            &OpenOptions {
                allow_dirty: false,
                writable: false,
            },
        )
        .unwrap(),
    )
}

fn btrfs_back(image: &Path) -> Box<dyn BackDyn> {
    Box::new(
        BtrfsFs::open(
            Box::new(FileSource::open(image.to_str().unwrap()).unwrap()),
            0,
        )
        .unwrap(),
    )
}

fn ext4_check(image: &Path, when: &str) {
    let o = Command::new("e2fsck")
        .args(["-f", "-n"])
        .arg(image)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{when}:\n{}",
        String::from_utf8_lossy(&o.stdout)
    );
}

fn btrfs_check(image: &Path, when: &str) {
    let o = Command::new("btrfs")
        .args(["check", "--check-data-csum"])
        .arg(image)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{when}:\n{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn conflicts_on_ext4() {
    scenarios("ext4", image_ext4, ext4_back, ext4_check);
}

#[test]
fn conflicts_on_btrfs() {
    scenarios("btrfs", image_btrfs, btrfs_back, btrfs_check);
}
