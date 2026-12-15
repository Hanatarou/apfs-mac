//! Several marked entries: one operation deletes them all (a folder with what
//! is inside it too), moves them all or verifies every file among them;
//! e2fsck is the judge. An empty list starts nothing. Skipped when e2fsprogs
//! is not installed.

#![cfg(unix)]

use std::process::Command;

use rawfscore::App;
use rawfscore::app::{Progress, TaskOp};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("-V").output().is_ok()
}

#[test]
fn several_marked_entries_are_all_deleted() {
    if !have("mkfs.ext4") || !have("e2fsck") {
        eprintln!("skipping: e2fsprogs not installed");
        return;
    }
    let base = std::env::temp_dir().join(format!("rawfs-delmany-{}", std::process::id()));
    let tree = base.join("tree");
    std::fs::create_dir_all(tree.join("sub/deeper")).expect("tree");
    std::fs::write(tree.join("sub/deeper/in.txt"), vec![7u8; 100_000]).expect("file");
    for n in ["f.txt", "g.txt", "keep.txt"] {
        std::fs::write(tree.join(n), n.as_bytes()).expect("file");
    }
    let image = base.join("d.img");
    std::fs::File::create(&image)
        .and_then(|f| f.set_len(16 << 20))
        .expect("image");
    assert!(
        Command::new("mkfs.ext4")
            .args(["-q", "-F", "-d"])
            .arg(&tree)
            .arg(&image)
            .status()
            .expect("mkfs")
            .success()
    );

    let mut app = App::default();
    app.source_path = image.to_string_lossy().into_owned();
    app.write_mode = true;
    app.open_source();
    app.selected = app.entries.iter().position(|e| e.name == "f.txt");
    assert!(app.selected.is_some(), "f.txt is listed");

    // Nothing to delete: the task does not start.
    assert!(app.begin_task(TaskOp::DeleteMany(Vec::new())).is_none());

    let names: Vec<String> = ["f.txt", "sub", "g.txt"].map(String::from).to_vec();
    let mut task = app
        .begin_task(TaskOp::DeleteMany(names))
        .expect("the task starts");
    task.run(&Progress::default());
    app.end_task(task, false);

    let left: Vec<&str> = app
        .entries
        .iter()
        .map(|e| e.name.as_str())
        .filter(|n| *n != "lost+found")
        .collect();
    assert_eq!(
        left,
        ["keep.txt"],
        "only the entry that was not listed stays"
    );
    drop(app);
    let clean = Command::new("e2fsck")
        .args(["-fn"])
        .arg(&image)
        .output()
        .expect("e2fsck");
    assert!(
        clean.status.success(),
        "e2fsck: {}",
        String::from_utf8_lossy(&clean.stdout)
    );
    let _ = std::fs::remove_dir_all(&base);
}

/// Move with several rows marked moves them all into the folder; Verify
/// reads every file among them (the folder is left out) and passes.
#[test]
fn several_marked_entries_are_all_moved_and_verified() {
    if !have("mkfs.ext4") || !have("e2fsck") {
        eprintln!("skipping: e2fsprogs not installed");
        return;
    }
    let base = std::env::temp_dir().join(format!("rawfs-movemany-{}", std::process::id()));
    let tree = base.join("tree");
    std::fs::create_dir_all(tree.join("dest")).expect("tree");
    std::fs::create_dir_all(tree.join("sub")).expect("tree");
    std::fs::write(tree.join("sub/in.txt"), vec![7u8; 100_000]).expect("file");
    for n in ["f.txt", "g.txt", "keep.txt"] {
        std::fs::write(tree.join(n), n.repeat(5000)).expect("file");
    }
    let image = base.join("m.img");
    std::fs::File::create(&image)
        .and_then(|f| f.set_len(16 << 20))
        .expect("image");
    assert!(
        Command::new("mkfs.ext4")
            .args(["-q", "-F", "-d"])
            .arg(&tree)
            .arg(&image)
            .status()
            .expect("mkfs")
            .success()
    );

    let mut app = App::default();
    app.source_path = image.to_string_lossy().into_owned();
    app.write_mode = true;
    app.open_source();
    let names: Vec<String> = ["f.txt", "sub", "g.txt"].map(String::from).to_vec();

    // Verify: the two files are read, the folder is left out.
    let p = Progress::default();
    let mut task = app
        .begin_task(TaskOp::VerifyMany(names.clone()))
        .expect("verify starts");
    task.run(&p);
    app.end_task(task, false);
    assert_eq!(p.files_done.load(std::sync::atomic::Ordering::Relaxed), 2);
    assert_eq!(
        p.done.load(std::sync::atomic::Ordering::Relaxed),
        2 * 5 * 5000
    );
    // Only a folder: nothing to verify, the task does not start.
    assert!(
        app.begin_task(TaskOp::VerifyMany(vec!["sub".into()]))
            .is_none()
    );

    // Move: all three go into /dest (a relative path), nothing else moves.
    assert!(
        app.begin_task(TaskOp::MoveMany {
            names: Vec::new(),
            folder: "dest".into()
        })
        .is_none()
    );
    let mut task = app
        .begin_task(TaskOp::MoveMany {
            names,
            folder: "dest".into(),
        })
        .expect("move starts");
    task.run(&Progress::default());
    app.end_task(task, false);
    let left: Vec<&str> = app
        .entries
        .iter()
        .map(|e| e.name.as_str())
        .filter(|n| *n != "lost+found")
        .collect();
    assert_eq!(left, ["dest", "keep.txt"]);
    let fs = app.target.as_ref().expect("open").as_fs();
    let mut moved: Vec<String> = fs
        .list("/dest")
        .expect("dest")
        .into_iter()
        .map(|e| e.name)
        .filter(|n| n != "." && n != "..")
        .collect();
    moved.sort();
    assert_eq!(moved, ["f.txt", "g.txt", "sub"]);
    assert!(
        fs.list("/dest/sub")
            .expect("sub")
            .iter()
            .any(|e| e.name == "in.txt")
    );
    drop(app);
    let clean = Command::new("e2fsck")
        .args(["-fn"])
        .arg(&image)
        .output()
        .expect("e2fsck");
    assert!(
        clean.status.success(),
        "e2fsck: {}",
        String::from_utf8_lossy(&clean.stdout)
    );
    let _ = std::fs::remove_dir_all(&base);
}
