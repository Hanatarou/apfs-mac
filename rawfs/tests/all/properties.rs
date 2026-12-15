//! The "Linux properties" window sends one operation: owner, mode, extended
//! attributes and marks together. A marked entry is freed first and marked
//! again last; when something fails, its marks come back. Skipped when
//! e2fsprogs is not installed.

#![cfg(unix)]

use std::process::Command;

use rawfscore::App;
use rawfscore::app::{Progress, TaskOp, Touched};

fn select(app: &mut App, name: &str) {
    app.selected = app.entries.iter().position(|e| e.name == name);
    assert!(app.selected.is_some(), "{name} is listed");
}

fn run(app: &mut App, op: TaskOp) {
    select(app, "f.txt");
    let mut task = app.begin_task(op).expect("the task starts");
    task.run(&Progress::default());
    app.end_task(task, false);
    select(app, "f.txt");
}

fn change(
    mode: &str,
    owner: &str,
    protect: Option<(bool, bool)>,
    attrs: Vec<(&str, Option<&[u8]>)>,
) -> TaskOp {
    TaskOp::Permissions {
        mode: mode.into(),
        owner: owner.into(),
        protect,
        attrs: attrs
            .into_iter()
            .map(|(n, v)| (n.to_string(), v.map(<[u8]>::to_vec)))
            .collect(),
    }
}

#[test]
fn a_marked_entry_is_freed_changed_and_marked_again() {
    if Command::new("mkfs.ext4").arg("-V").output().is_err() {
        eprintln!("skipping: mkfs.ext4 not installed");
        return;
    }
    let base = std::env::temp_dir().join(format!("rawfs-props-{}", std::process::id()));
    let tree = base.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    std::fs::write(tree.join("f.txt"), b"hello").expect("file");
    let image = base.join("p.img");
    std::fs::File::create(&image)
        .and_then(|f| f.set_len(16 << 20))
        .expect("image");
    let made = Command::new("mkfs.ext4")
        .args(["-q", "-F", "-d"])
        .arg(&tree)
        .arg(&image)
        .status()
        .expect("mkfs")
        .success();
    assert!(made);

    let mut app = App::default();
    app.source_path = image.to_string_lossy().into_owned();
    app.write_mode = true;
    app.open_source();
    select(&mut app, "f.txt");
    let before = app.selected_metadata().expect("metadata");

    run(
        &mut app,
        TaskOp::Protect {
            immutable: true,
            append: false,
        },
    );
    assert!(app.selected_metadata().expect("metadata").immutable);

    // Nothing but the marks may change while the entry is marked.
    run(
        &mut app,
        change("600", "1000:1000", None, vec![("user.k", Some(b"v"))]),
    );
    let m = app.selected_metadata().expect("metadata");
    assert_eq!(m.mode, before.mode, "the mode stays");
    assert!(m.attributes.is_empty(), "no attribute was set");
    assert!(m.immutable);

    // Freed in the same window: everything goes through, marks off.
    run(
        &mut app,
        change(
            "600",
            "1000:100",
            Some((false, false)),
            vec![("user.k", Some(b"v"))],
        ),
    );
    let m = app.selected_metadata().expect("metadata");
    assert_eq!((m.mode & 0o7777, m.uid, m.gid), (0o600, 1000, 100));
    assert!(!m.immutable && !m.append);
    assert_eq!(m.attributes, vec![("user.k".to_string(), b"v".to_vec())]);

    // Marked again together with the changes (removal of an attribute).
    run(
        &mut app,
        change(
            "640",
            "1000:100",
            Some((true, false)),
            vec![("user.k", None)],
        ),
    );
    let m = app.selected_metadata().expect("metadata");
    assert_eq!(m.mode & 0o7777, 0o640);
    assert!(m.immutable);
    assert!(m.attributes.is_empty());

    // A change that fails while freeing gives the mark back.
    run(
        &mut app,
        change(
            "600",
            "1000:100",
            Some((false, false)),
            vec![("bad", Some(b"x"))],
        ),
    );
    let m = app.selected_metadata().expect("metadata");
    assert!(m.immutable, "the mark is back");
    assert_eq!(m.mode & 0o7777, 0o600, "what came before the failure stays");

    drop(app);
    let _ = std::fs::remove_dir_all(&base);
}

fn run_many(app: &mut App, names: &[&str], what: Touched) -> String {
    let op = TaskOp::PermissionsMany {
        names: names.iter().map(|n| n.to_string()).collect(),
        what,
    };
    let mut task = app.begin_task(op).expect("the task starts");
    task.run(&Progress::default());
    app.end_task(task, false);
    app.status.clone()
}

#[test]
fn several_entries_get_only_what_was_touched() {
    if Command::new("mkfs.ext4").arg("-V").output().is_err() {
        eprintln!("skipping: mkfs.ext4 not installed");
        return;
    }
    let base = std::env::temp_dir().join(format!("rawfs-props-many-{}", std::process::id()));
    let tree = base.join("tree");
    std::fs::create_dir_all(tree.join("sub")).expect("tree");
    std::fs::write(tree.join("f.txt"), b"one").expect("file");
    std::fs::write(tree.join("g.txt"), b"two").expect("file");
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
    let mode = |app: &App, n: &str| app.metadata_of(n).expect("metadata").mode & 0o7777;
    let names = ["f.txt", "g.txt", "sub"];

    // Different modes; group write on for all, nothing else touched.
    run_many(
        &mut app,
        &["f.txt"],
        Touched {
            set: 0,
            clear: 0o077,
            ..Touched::default()
        },
    );
    run_many(
        &mut app,
        &["g.txt"],
        Touched {
            set: 0o044,
            clear: 0o033,
            ..Touched::default()
        },
    );
    let (f0, g0, s0) = (mode(&app, "f.txt"), mode(&app, "g.txt"), mode(&app, "sub"));
    assert_eq!((f0 & 0o077, g0 & 0o077), (0, 0o044));
    run_many(
        &mut app,
        &names,
        Touched {
            set: 0o020,
            ..Touched::default()
        },
    );
    assert_eq!(mode(&app, "f.txt"), f0 | 0o020);
    assert_eq!(mode(&app, "g.txt"), g0 | 0o020);
    assert_eq!(mode(&app, "sub"), s0 | 0o020);

    // Only the group changes: the owner of each stays.
    let owners: Vec<u32> = names
        .iter()
        .map(|n| app.metadata_of(n).unwrap().uid)
        .collect();
    run_many(
        &mut app,
        &names,
        Touched {
            gid: Some(100),
            ..Touched::default()
        },
    );
    for (n, uid) in names.iter().zip(&owners) {
        let m = app.metadata_of(n).unwrap();
        assert_eq!((m.uid, m.gid), (*uid, 100), "{n}");
    }

    // Marks for all of them, then a mode change that frees and marks again.
    run_many(
        &mut app,
        &names,
        Touched {
            immutable: Some(true),
            ..Touched::default()
        },
    );
    assert!(names.iter().all(|n| app.metadata_of(n).unwrap().immutable));
    let status = run_many(
        &mut app,
        &names,
        Touched {
            set: 0o002,
            ..Touched::default()
        },
    );
    assert!(
        names.iter().all(|n| mode(&app, n) & 0o002 == 0),
        "marked entries refuse a mode change"
    );
    assert!(!status.is_empty(), "the failures are reported");
    run_many(
        &mut app,
        &names,
        Touched {
            set: 0o002,
            immutable: Some(false),
            ..Touched::default()
        },
    );
    for n in names {
        let m = app.metadata_of(n).unwrap();
        assert!(!m.immutable && m.mode & 0o002 != 0, "{n}");
    }

    // One marked entry among others: the others change, the marked one does not.
    run_many(
        &mut app,
        &["g.txt"],
        Touched {
            immutable: Some(true),
            ..Touched::default()
        },
    );
    run_many(
        &mut app,
        &names,
        Touched {
            clear: 0o002,
            ..Touched::default()
        },
    );
    assert_eq!(mode(&app, "g.txt") & 0o002, 0o002, "the marked one stays");
    assert_eq!(mode(&app, "f.txt") & 0o002, 0);
    assert_eq!(mode(&app, "sub") & 0o002, 0);

    // The same extended attribute on several entries, and its removal (an
    // entry that lacks it is left alone, so the rest are still done).
    run_many(
        &mut app,
        &["g.txt"],
        Touched {
            immutable: Some(false),
            ..Touched::default()
        },
    );
    let value = |app: &App, n: &str| {
        app.metadata_of(n)
            .unwrap()
            .attributes
            .into_iter()
            .find(|(k, _)| k == "user.note")
            .map(|(_, v)| v)
    };
    run_many(
        &mut app,
        &names,
        Touched {
            attrs: vec![("user.note".into(), Some(b"hi".to_vec()))],
            ..Touched::default()
        },
    );
    for n in names {
        assert_eq!(value(&app, n).as_deref(), Some(&b"hi"[..]), "{n}");
    }
    run_many(
        &mut app,
        &["f.txt"],
        Touched {
            attrs: vec![("user.note".into(), None)],
            ..Touched::default()
        },
    );
    let status = run_many(
        &mut app,
        &names,
        Touched {
            attrs: vec![("user.note".into(), None)],
            ..Touched::default()
        },
    );
    for n in names {
        assert_eq!(value(&app, n), None, "{n}");
    }
    assert!(!status.is_empty());

    drop(app);
    let _ = std::fs::remove_dir_all(&base);
}
