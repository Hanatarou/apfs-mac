//! The application opens ZFS pools that span several disks: the members are
//! found among the other images of the folder (and the disks of the
//! machine), whichever member the user opened.

use std::path::PathBuf;

use rawfscore::App;
use rawfscore::app::Target;

use crate::zfs_common::{Item, copy_sparse, fixtures, manifest, sha};

fn folder(tag: &str, names: &[&str]) -> Option<(PathBuf, Vec<PathBuf>)> {
    let dir = std::env::temp_dir().join(format!("rawfs-pool-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut out = Vec::new();
    for n in names {
        let from = fixtures().join(n);
        if !from.exists() {
            eprintln!("skipping: {} missing", from.display());
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        let to = dir.join(n);
        copy_sparse(&from, &to);
        out.push(to);
    }
    Some((dir, out))
}

fn open(app: &mut App, path: &PathBuf, write: bool) {
    app.source_path = path.to_string_lossy().into_owned();
    app.write_mode = write;
    app.open_source();
}

fn check_files(app: &App, name: &str, skip: &[&str]) -> usize {
    let items: Vec<Item> = manifest(name).expect("manifest");
    let fs = app.target.as_ref().expect("a volume is open").as_fs();
    let mut n = 0;
    for it in items.iter().filter(|i| i.kind == 'f') {
        if skip
            .iter()
            .any(|s| it.path == *s || it.path.starts_with(&format!("{s}/")))
        {
            continue;
        }
        let p = format!("/{}", it.path);
        let data = fs
            .read_file_all(&p, 1 << 30)
            .unwrap_or_else(|e| panic!("{name}: read {p}: {e}"));
        assert_eq!(sha(&data), it.hash, "{name}: content of {p}");
        n += 1;
    }
    n
}

fn layout(name: &str, disks: usize) {
    let names: Vec<String> = (0..disks).map(|i| format!("zfs-{name}-{i}.img")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let Some((dir, paths)) = folder(name, &refs) else {
        return;
    };
    // Whichever member is opened, the whole pool is found.
    for first in [0, disks - 1] {
        let mut app = App::default();
        open(&mut app, &paths[first], false);
        assert!(app.target.is_some(), "{name}: not opened: {}", app.status);
        let members = &app.opened.as_ref().unwrap().members;
        assert_eq!(members.len(), disks, "{name}: members {members:?}");
        assert!(check_files(&app, name, &["plain"]) > 10, "{name}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn app_opens_a_zfs_mirror_from_either_disk() {
    layout("mirror", 2);
}

#[test]
fn app_opens_zfs_raidz_pools_from_any_disk() {
    layout("raidz1", 3);
    layout("raidz2", 4);
}

/// Another pool's images in the same folder are not taken for members, and
/// a single-disk pool keeps opening alone.
#[test]
fn app_ignores_other_pools_next_to_it() {
    let Some((dir, paths)) = folder(
        "mixed",
        &["zfs-mirror-0.img", "zfs-mirror-1.img", "zfs-basic.img"],
    ) else {
        return;
    };
    let mut app = App::default();
    open(&mut app, &paths[2], false);
    assert!(app.target.is_some(), "{}", app.status);
    let o = app.opened.as_ref().unwrap();
    assert!(o.members.len() <= 1, "foreign members: {:?}", o.members);
    drop(app);
    let mut app = App::default();
    open(&mut app, &paths[0], false);
    assert_eq!(app.opened.as_ref().unwrap().members.len(), 2);
    let _ = std::fs::remove_dir_all(dir);
}

/// Writing on a mirror through the application reaches both disks: the
/// pool reads back from either of them alone and from both.
#[test]
fn app_writes_a_zfs_mirror_on_both_disks() {
    let Some((dir, paths)) = folder("wmirror", &["zfs-w-mirror-0.img", "zfs-w-mirror-1.img"])
    else {
        return;
    };
    let mut app = App::default();
    open(&mut app, &paths[1], true);
    assert!(
        app.target.as_ref().is_some_and(|t| t.writable()),
        "writable: {}",
        app.status
    );
    assert_eq!(app.opened.as_ref().unwrap().members.len(), 2);
    let body: Vec<u8> = (0..700_000u32).map(|i| (i % 253) as u8).collect();
    match app.target.as_mut().unwrap() {
        Target::Other(fs) => {
            fs.write_from("/via-app.bin", body.len() as u64, &mut &body[..])
                .expect("write");
            fs.make_dir("/via-app-dir").expect("mkdir");
        }
        _ => panic!("a ZFS pool is an engine volume"),
    }
    drop(app);
    for first in [0, 1] {
        let mut app = App::default();
        open(&mut app, &paths[first], false);
        let fs = app.target.as_ref().unwrap().as_fs();
        assert_eq!(fs.read_file_all("/via-app.bin", 1 << 24).unwrap(), body);
        assert!(fs.lookup("/via-app-dir").unwrap().is_dir);
    }
    // each disk alone also holds the whole pool
    for p in &paths {
        let src = rawfscore::disk::FileSource::open(p.to_str().unwrap()).unwrap();
        let fs = rawfscore::fs_zfs::open(Box::new(src), 0, false).expect("alone");
        assert_eq!(fs.read_file_all("/via-app.bin", 1 << 24).unwrap(), body);
    }
    // the pool is clean for zdb
    if let Some((ok, text)) = crate::zfs_common::zdb_check(&dir, "rfwm") {
        assert!(ok, "zdb:\n{text}");
    }
    let _ = std::fs::remove_dir_all(dir);
}
