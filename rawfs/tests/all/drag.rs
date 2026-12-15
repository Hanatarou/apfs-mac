//! What a drag out of the window offers and reads, on an image made on the
//! spot. Skipped when e2fsprogs is not installed.

#![cfg(unix)]

use std::process::Command;

use rawfscore::App;

#[test]
fn drag_lists_and_reads_from_the_volume() {
    if Command::new("mkfs.ext4").arg("-V").output().is_err() {
        eprintln!("skipping: mkfs.ext4 not installed");
        return;
    }
    let base = std::env::temp_dir().join(format!("rawfs-drag-{}", std::process::id()));
    let tree = base.join("tree");
    std::fs::create_dir_all(tree.join("roms/sub")).expect("tree");
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(tree.join("roms/sub/big.bin"), &data).expect("file");
    // Two names that are one for Windows.
    std::fs::write(tree.join("roms/a.txt"), b"lower").expect("file");
    std::fs::write(tree.join("roms/A.txt"), b"upper").expect("file");
    std::os::unix::fs::symlink("a.txt", tree.join("roms/link")).expect("link");
    let image = base.join("drag.img");
    std::fs::File::create(&image)
        .and_then(|f| f.set_len(32 << 20))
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
    app.open_source();
    let mut source = app.drag_source(&["roms".to_string()]).expect("source");
    let (items, skipped) = source.list().expect("list");
    assert_eq!(skipped, 1, "the symbolic link");
    let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names[0], "roms");
    assert!(names.contains(&"roms\\sub"));
    let folder = names.iter().position(|n| *n == "roms\\sub").expect("sub");
    let file = names
        .iter()
        .position(|n| *n == "roms\\sub\\big.bin")
        .expect("big");
    assert!(folder < file, "a folder comes before its content");
    let mut lower: Vec<String> = names.iter().map(|n| n.to_lowercase()).collect();
    lower.sort();
    lower.dedup();
    assert_eq!(lower.len(), names.len(), "names collide: {names:?}");

    let big = &items[file];
    assert_eq!(big.size, data.len() as u64);
    let mut read = Vec::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let n = source
            .read(&big.src, read.len() as u64, &mut buf)
            .expect("read");
        if n == 0 {
            break;
        }
        read.extend_from_slice(&buf[..n]);
    }
    assert_eq!(read, data);

    // The same entries copied straight into a host folder, with one progress
    // and one cancellation for all of them.
    let out = base.join("out");
    std::fs::create_dir_all(&out).expect("out");
    let plans = app.drag_plans(&["roms".to_string()], &out.to_string_lossy());
    assert_eq!(plans.len(), 1);
    let p = rawfscore::app::Progress::default();
    let results = rawfscore::app::run_extracts(&plans, &p);
    assert_eq!(results.len(), 1);
    let report = results[0].as_ref().expect("copy");
    assert!(!report.cancelled);
    assert_eq!(
        std::fs::read(out.join("roms/sub/big.bin")).expect("copy"),
        data
    );
    assert_eq!(
        p.files_done.load(std::sync::atomic::Ordering::Relaxed),
        report.files as u64
    );

    // Cancelled before it starts: nothing is written and the rest is not run.
    let out2 = base.join("out2");
    std::fs::create_dir_all(&out2).expect("out2");
    let plans = app.drag_plans(&["roms".to_string()], &out2.to_string_lossy());
    let stop = rawfscore::app::Progress::default();
    stop.cancel
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let results = rawfscore::app::run_extracts(&plans, &stop);
    assert!(results[0].as_ref().expect("run").cancelled);
    assert!(!out2.join("roms/sub/big.bin").exists());
    let _ = std::fs::remove_dir_all(base);
}
