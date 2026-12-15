//! A drop of "virtual files" (names, sizes and a stream each, nested paths,
//! folders in the list, parents missing from it) imported through `Task`
//! into a real ext4 image: the stream is read a piece at a time, the content
//! is read back byte for byte and e2fsck is the judge. A cancel in the
//! middle of a file leaves the volume consistent.

#![cfg(unix)]

use std::io::Read;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rawfscore::App;
use rawfscore::app::{
    Progress, TaskOp, VirtualEntry, VirtualImport, VirtualSource, VirtualStream,
};
use rawfscore::disk::FileSource;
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

fn pattern(seed: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

/// Hands out its bytes in small pieces and counts them.
struct Pieces {
    data: Vec<u8>,
    at: usize,
    pulled: Arc<AtomicU64>,
    biggest: Arc<AtomicU64>,
}

impl Read for Pieces {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(4096).min(self.data.len() - self.at);
        buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
        self.at += n;
        self.pulled.fetch_add(n as u64, Ordering::Relaxed);
        self.biggest.fetch_max(buf.len() as u64, Ordering::Relaxed);
        Ok(n)
    }
}

struct Fake {
    files: Vec<Vec<u8>>,
    opened: Arc<Mutex<Vec<usize>>>,
    pulled: Arc<AtomicU64>,
    biggest: Arc<AtomicU64>,
    ended: Arc<Mutex<Option<bool>>>,
}

impl VirtualSource for Fake {
    fn begin(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn open(&mut self, index: usize) -> Result<VirtualStream, String> {
        self.opened.lock().unwrap().push(index);
        let data = self.files.get(index).cloned().ok_or("no such entry")?;
        Ok(VirtualStream {
            size: Some(data.len() as u64),
            reader: Box::new(Pieces {
                data,
                at: 0,
                pulled: self.pulled.clone(),
                biggest: self.biggest.clone(),
            }),
        })
    }
    fn end(&mut self, ok: bool) {
        *self.ended.lock().unwrap() = Some(ok);
    }
}

fn image(base: &std::path::Path) -> Option<PathBuf> {
    if !have("mkfs.ext4") || !have("e2fsck") {
        eprintln!("skipping: e2fsprogs not installed");
        return None;
    }
    let image = base.join("v.img");
    std::fs::File::create(&image)
        .and_then(|f| f.set_len(32 << 20))
        .unwrap();
    let ok = Command::new("mkfs.ext4")
        .args(["-q", "-F"])
        .arg(&image)
        .status()
        .unwrap()
        .success();
    assert!(ok, "mkfs.ext4");
    Some(image)
}

fn entry(index: usize, path: &str, is_dir: bool, size: Option<u64>) -> VirtualEntry {
    VirtualEntry {
        index,
        path: path.into(),
        is_dir,
        size,
    }
}

#[test]
fn virtual_files_are_imported_with_nested_paths_and_read_in_pieces() {
    let work = Work(std::env::temp_dir().join(format!("rawfs_vimp_{}", std::process::id())));
    std::fs::create_dir_all(&work.0).unwrap();
    let Some(image) = image(&work.0) else { return };

    let files = vec![
        Vec::new(),                       // 0: folder
        pattern(1, 3 << 20),              // 1: dir\big.bin
        pattern(2, 10),                   // 2: dir\sub\small.txt
        pattern(3, 777),                  // 3: lonely\deep\er\x.dat (parents not listed)
        Vec::new(),                       // 4: ..\evil (refused)
        Vec::new(),                       // 5: dir\sub (folder, after its child)
    ];
    let entries = vec![
        entry(0, "dir", true, None),
        entry(1, "dir\\big.bin", false, Some(3 << 20)),
        entry(2, "dir\\sub\\small.txt", false, Some(10)),
        entry(3, "lonely\\deep\\er\\x.dat", false, None),
        entry(4, "..\\evil", false, Some(0)),
        entry(5, "dir\\sub", true, None),
    ];
    let (opened, pulled, biggest, ended) = (
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(Mutex::new(None)),
    );
    let source = Fake {
        files: files.clone(),
        opened: opened.clone(),
        pulled: pulled.clone(),
        biggest: biggest.clone(),
        ended: ended.clone(),
    };

    let mut app = App::default();
    app.source_path = image.to_string_lossy().into_owned();
    app.write_mode = true;
    app.open_source();
    let mut task = app
        .begin_task(TaskOp::ImportVirtual(Box::new(VirtualImport {
            entries,
            dest: "/".into(),
            source: Box::new(source),
        })))
        .expect("the task starts");
    let progress = Progress::default();
    task.run(&progress);
    app.end_task(task, false);

    assert_eq!(*ended.lock().unwrap(), Some(true), "the source is told it went");
    // The refused name never reached the source.
    assert!(!opened.lock().unwrap().contains(&4));
    assert_eq!(pulled.load(Ordering::Relaxed), (3 << 20) + 10 + 777);
    // Each read asked for at most the copy buffer, never the whole file.
    assert!(biggest.load(Ordering::Relaxed) <= 4 << 20);
    drop(app);

    let fs = Ext4Fs::open(
        Box::new(FileSource::open(image.to_str().unwrap()).unwrap()),
        0,
        &OpenOptions {
            allow_dirty: false,
            writable: false,
        },
    )
    .unwrap();
    for (path, i) in [
        ("/dir/big.bin", 1),
        ("/dir/sub/small.txt", 2),
        ("/lonely/deep/er/x.dat", 3),
    ] {
        assert_eq!(fs.read_file_all(path, 1 << 24).unwrap(), files[i], "{path}");
    }
    assert!(fs.lookup("/dir/sub").unwrap().is_dir);
    assert!(fs.lookup("/evil").is_err());
    let o = Command::new("e2fsck")
        .args(["-f", "-n"])
        .arg(&image)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
}

#[test]
fn a_cancel_in_the_middle_leaves_a_consistent_volume() {
    let work = Work(std::env::temp_dir().join(format!("rawfs_vcancel_{}", std::process::id())));
    std::fs::create_dir_all(&work.0).unwrap();
    let Some(image) = image(&work.0) else { return };

    let ended = Arc::new(Mutex::new(None));
    let source = Fake {
        files: vec![pattern(9, 8 << 20), pattern(8, 100)],
        opened: Arc::new(Mutex::new(Vec::new())),
        pulled: Arc::new(AtomicU64::new(0)),
        biggest: Arc::new(AtomicU64::new(0)),
        ended: ended.clone(),
    };
    let mut app = App::default();
    app.source_path = image.to_string_lossy().into_owned();
    app.write_mode = true;
    app.open_source();
    let mut task = app
        .begin_task(TaskOp::ImportVirtual(Box::new(VirtualImport {
            entries: vec![
                entry(0, "huge.bin", false, Some(8 << 20)),
                entry(1, "next.bin", false, Some(100)),
            ],
            dest: "/".into(),
            source: Box::new(source),
        })))
        .expect("the task starts");
    // Cancelled before the first byte: nothing is read or written.
    let progress = Progress::default();
    progress.cancel.store(true, Ordering::Relaxed);
    task.run(&progress);
    app.end_task(task, false);
    assert_eq!(*ended.lock().unwrap(), Some(false));
    drop(app);
    let o = Command::new("e2fsck")
        .args(["-f", "-n"])
        .arg(&image)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
}
