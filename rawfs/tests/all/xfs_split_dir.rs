//! A directory block that lies in more than one extent (what the kernel
//! makes when free space is too fragmented to give it whole). mkfs never
//! makes one, so the image is built with xfs_db: the second half of the
//! first block of a directory moves to far away blocks, then xfs_repair
//! rebuilds the free space trees around the new layout.

use std::process::Command;

use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;

use crate::xfs_common::*;

fn db(path: &std::path::Path, cmds: &[String]) -> String {
    let mut c = Command::new("xfs_db");
    c.arg("-x");
    for x in cmds {
        c.args(["-c", x]);
    }
    c.arg(path);
    let o = c.output().expect("xfs_db");
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn field(text: &str, name: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(name))
        .and_then(|l| l.trim_start().strip_prefix('='))
        .and_then(|v| v.split_whitespace().next().map(str::to_string))
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("no {name} in:\n{text}"))
}

fn names(fs: &dyn FileSystem, p: &str) -> Vec<String> {
    let mut v: Vec<String> = fs.list(p).unwrap().into_iter().map(|e| e.name).collect();
    v.sort();
    v
}

#[test]
fn xfs_directory_block_split_across_extents() {
    if !have_repair() {
        return;
    }
    for (name, u, mkfs) in [
        ("v5", "u3", &["-b", "size=1024", "-n", "size=4096", "-d", "agcount=2"][..]),
        (
            "v4",
            "u",
            &["-b", "size=1024", "-n", "size=4096", "-d", "agcount=2", "-m", "crc=0"][..],
        ),
    ] {
        let Some(img) = Img::new(&format!("split-{name}"), 400, mkfs) else {
            return;
        };
        let mut want: Vec<String> = Vec::new();
        {
            let mut fs = img.open_rw();
            fs.make_dir("/d").unwrap();
            for i in 0..40 {
                let n = format!("file-with-a-long-name-{i:05}");
                fs.write_from(&format!("/d/{n}"), 1, &mut &b"x"[..]).unwrap();
                want.push(n);
            }
        }
        repair_ok(img.path(), &format!("{name}: before splitting"));
        // find the directory and its extents
        let out = db(
            img.path(),
            &["path /d".into(), format!("print core.nextents core.format {u}.bmx")],
        );
        assert_eq!(field(&out, "core.nextents"), 1, "{name}: {out}");
        let start = out
            .split("startblock")
            .nth(1)
            .or_else(|| out.split("[").nth(1))
            .map(|_| ())
            .is_some();
        assert!(start, "{out}");
        let bmx = db(
            img.path(),
            &["path /d".into(), format!("print {u}.bmx[0].startoff {u}.bmx[0].startblock {u}.bmx[0].blockcount")],
        );
        let (off, blk, cnt) = (
            field(&bmx, &format!("{u}.bmx[0].startoff")),
            field(&bmx, &format!("{u}.bmx[0].startblock")),
            field(&bmx, &format!("{u}.bmx[0].blockcount")),
        );
        assert!(cnt >= 4, "{name}: the directory has {cnt} blocks");
        // move blocks 2 and 3 of the first directory block far away
        let far = 150_000u64;
        {
            use std::io::{Read, Seek, SeekFrom, Write};
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(img.path())
                .unwrap();
            let mut piece = vec![0u8; 2048];
            f.seek(SeekFrom::Start((blk + off + 2) * 1024)).unwrap();
            f.read_exact(&mut piece).unwrap();
            f.seek(SeekFrom::Start(far * 1024)).unwrap();
            f.write_all(&piece).unwrap();
        }
        let mut cmds = vec!["path /d".to_string()];
        // extents: [off, blk, 2], [off+2, far, 2], and the rest after
        let rest = cnt - 4;
        let mut extents = vec![(off, blk, 2), (off + 2, far, 2)];
        if rest > 0 {
            extents.push((off + 4, blk + 4, rest));
        }
        cmds.push(format!("write core.nextents {}", extents.len()));
        for (i, (o, b, c)) in extents.iter().enumerate() {
            cmds.push(format!("write {u}.bmx[{i}].startoff {o}"));
            cmds.push(format!("write {u}.bmx[{i}].startblock {b}"));
            cmds.push(format!("write {u}.bmx[{i}].blockcount {c}"));
        }
        let r = db(img.path(), &cmds);
        assert!(!r.contains("rror"), "{name}: {r}");
        // rebuild the free space trees around the new layout
        let rep = Command::new("xfs_repair")
            .arg("-f")
            .arg(img.path())
            .output()
            .expect("xfs_repair");
        assert!(rep.status.success(), "{name}: {}", String::from_utf8_lossy(&rep.stderr));
        repair_ok(img.path(), &format!("{name}: split image"));

        // reading the split block
        {
            let fs = img.open_ro();
            let mut got = names(&fs, "/d");
            want.sort();
            got.sort();
            assert_eq!(got, want, "{name}: names of the split directory");
        }
        // writing it: new names, removals, a rename
        {
            let mut fs = img.open_rw();
            for i in 40..70 {
                let n = format!("file-with-a-long-name-{i:05}");
                fs.write_from(&format!("/d/{n}"), 1, &mut &b"y"[..]).unwrap_or_else(|e| panic!("{name}: writing name {i}: {e}"));
                want.push(n);
            }
            for i in [3, 17, 55] {
                let n = format!("file-with-a-long-name-{i:05}");
                fs.delete(&format!("/d/{n}"), false).unwrap();
                want.retain(|x| *x != n);
            }
            fs.rename("/d/file-with-a-long-name-00005", "/d/renamed").unwrap();
            want.retain(|x| x != "file-with-a-long-name-00005");
            want.push("renamed".into());
        }
        repair_ok(img.path(), &format!("{name}: after writing the split directory"));
        let fs = img.open_ro();
        let mut got = names(&fs, "/d");
        want.sort();
        got.sort();
        assert_eq!(got, want, "{name}: names after the changes");
        // This kernel refuses V4 volumes ("Deprecated V4 format"): only V5.
        if name == "v5" {
            kernel_reads_it(img.path(), &want, name);
        }
    }
}

/// The Linux kernel mounts what the engine wrote (replaying nothing, since
/// the log is clean), lists the split directory, creates and removes names
/// in it and leaves a volume `xfs_repair -n` accepts.
fn kernel_reads_it(image: &std::path::Path, want: &[String], name: &str) {
    let dir = image.with_extension("kmnt");
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new("mount").args(["-o", "loop"]).arg(image).arg(&dir).output();
    let mounted = out.as_ref().map(|o| o.status.success()).unwrap_or(false);
    if !mounted {
        let _ = std::fs::remove_dir(&dir);
        crate::strict::missing("mounting an XFS image (loop device)");
        return;
    }
    struct Umount(std::path::PathBuf);
    impl Drop for Umount {
        fn drop(&mut self) {
            let _ = Command::new("umount").arg(&self.0).status();
            let _ = std::fs::remove_dir(&self.0);
        }
    }
    {
        let _u = Umount(dir.clone());
        let mut got: Vec<String> = std::fs::read_dir(dir.join("d"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        got.sort();
        let mut want = want.to_vec();
        want.sort();
        assert_eq!(got, want, "{name}: the kernel lists the same names");
        for i in 0..40 {
            std::fs::write(dir.join(format!("d/kernel-made-{i:03}-with-a-long-enough-name")), b"k").unwrap();
        }
        std::fs::remove_file(dir.join("d/renamed")).unwrap();
    }
    repair_ok(image, &format!("{name}: after the kernel wrote in the split directory"));
}
