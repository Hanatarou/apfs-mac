//! The journal: a write cut at every point, and logs left by the Linux
//! kernel.

use std::path::Path;
use std::process::Command;

use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};

use crate::ext4_safety::{Image, have_tools, pattern};


const RW: OpenOptions = OpenOptions {
    allow_dirty: false,
    writable: true,
};

fn open(path: &Path, writes: usize) -> Option<Ext4Fs> {
    let source = crate::cut::cut_source(path, writes);
    Ext4Fs::open(Box::new(source), 0, &RW).ok()
}

fn check(path: &Path, when: &str) {
    let o = Command::new("e2fsck")
        .args(["-f", "-n"])
        .arg(path)
        .output()
        .expect("e2fsck");
    assert!(
        o.status.success(),
        "{when}:\n{}",
        String::from_utf8_lossy(&o.stdout)
    );
}

/// Cuts the power after every write of `work`; afterwards both e2fsck (on one
/// copy) and this program (on another) replay the journal.
fn cut_everywhere(
    img: &Image,
    what: &str,
    work: impl Fn(&mut Ext4Fs) -> bool,
    judge: impl Fn(&Ext4Fs, &str),
) {
    let cut_copy = img.path().with_extension("cut");
    let theirs = img.path().with_extension("fsck");
    crate::cut::until_done(what, 10_000, |cut, when| {
        let done = crate::cut::cut_round(
            img.path(),
            &cut_copy,
            cut,
            |p, c| open(p, c).expect("open"),
            |fs| work(fs),
        );

        // Reading it dirty already shows the recovered state.
        let source = FileSource::open(cut_copy.to_str().unwrap()).expect("open");
        let dirty = OpenOptions {
            allow_dirty: true,
            writable: false,
        };
        judge(
            &Ext4Fs::open(Box::new(source), 0, &dirty).expect("read dirty"),
            &format!("{when} (read only)"),
        );

        std::fs::copy(&cut_copy, &theirs).expect("copy");
        let o = Command::new("e2fsck")
            .args(["-p", "-E", "journal_only"])
            .arg(&theirs)
            .output()
            .expect("e2fsck");
        assert!(
            o.status.code().is_some_and(|c| c <= 1),
            "{when}: {}",
            String::from_utf8_lossy(&o.stdout)
        );
        check(&theirs, &format!("{when}, replayed by e2fsck"));

        let fs = open(&cut_copy, usize::MAX).expect("replay");
        judge(&fs, when);
        drop(fs);
        check(&cut_copy, &format!("{when}, replayed here"));
        done
    });
    let _ = std::fs::remove_file(cut_copy);
    let _ = std::fs::remove_file(theirs);
}

fn interrupted(name: &str, mkfs: &[&str]) {
    if !have_tools() {
        return;
    }
    let img = Image::new(name, 64, mkfs);
    let old = pattern(300 << 10, 1);
    let new = pattern(200 << 10, 2);
    {
        let mut fs = img.open();
        fs.write_file("/f", &old).expect("setup");
        fs.make_dir("/d").expect("setup");
        for i in 0..30 {
            fs.write_file(&format!("/d/{i:02}"), b"small")
                .expect("setup");
        }
    }
    let whole = |fs: &Ext4Fs, when: &str| {
        let read = fs.read_file_all("/f", 1 << 24).expect("read");
        assert!(read == old || read == new, "mixed content, {when}");
    };
    cut_everywhere(
        &img,
        "overwrite",
        |fs| fs.write_file("/f", &new).is_ok(),
        whole,
    );
    cut_everywhere(
        &img,
        "new file",
        |fs| fs.write_file("/g", &new).is_ok(),
        whole,
    );
    cut_everywhere(&img, "new folder", |fs| fs.make_dir("/e").is_ok(), whole);
    cut_everywhere(
        &img,
        "delete",
        |fs| fs.delete("/d/07", false).is_ok(),
        whole,
    );
}

#[test]
fn ext4_interrupted_anywhere() {
    interrupted("cutj", &["-J", "size=4"]);
}

#[test]
fn ext4_without_checksums_interrupted_anywhere() {
    interrupted(
        "cutjn",
        &["-J", "size=4", "-b", "1024", "-O", "^metadata_csum,^64bit"],
    );
}

/// A volume copied while mounted: the kernel's log is still to be applied.
#[test]
fn replays_the_kernel_journal() {
    if !have_tools() {
        return;
    }
    for mkfs in [
        &["-J", "size=8"][..],
        &["-J", "size=8", "-b", "1024", "-O", "^metadata_csum,^64bit"][..],
    ] {
        let img = Image::new("kjournal", 128, mkfs);
        let dir = img.path().with_extension("mnt");
        let copy = img.path().with_extension("dirty");
        std::fs::create_dir_all(&dir).expect("mount point");
        let mounted = Command::new("mount")
            .args(["-o", "loop,commit=1"])
            .arg(img.path())
            .arg(&dir)
            .status()
            .is_ok_and(|s| s.success());
        if !mounted {
            eprintln!("skipping: cannot mount here");
            let _ = std::fs::remove_dir(&dir);
            return;
        }
        let content = pattern(40_000, 7);
        for round in 0..4 {
            for i in 0..60 {
                std::fs::write(dir.join(format!("k{i}")), &content).expect("kernel write");
            }
            // Freed directory and tree blocks produce revoke records.
            let sub = dir.join(format!("sub{round}"));
            std::fs::create_dir(&sub).expect("mkdir");
            for i in 0..200 {
                std::fs::write(sub.join(format!("{i:0100}")), b"y").expect("kernel write");
            }
            if round < 3 {
                std::fs::remove_dir_all(&sub).expect("remove");
            }
        }
        let sync = std::fs::File::open(dir.join("k0")).expect("open");
        sync.sync_all().expect("sync");
        drop(sync);
        // The copy is not atomic: if the kernel was still writing back file
        // data while it ran, the journal could describe blocks the copy read
        // before they were written (zeros in the replayed file). Flush
        // everything and let the kernel go quiet first; the journal stays
        // unreplayed, which is the point of the test.
        let _ = Command::new("sync").status();
        std::thread::sleep(std::time::Duration::from_millis(2500));
        let _ = Command::new("sync").status();
        std::fs::copy(img.path(), &copy).expect("copy while mounted");
        let _ = Command::new("umount").arg(&dir).status();
        let _ = std::fs::remove_dir(&dir);

        // Really dirty: without the log this would not pass.
        let o = Command::new("dumpe2fs")
            .arg("-h")
            .arg(&copy)
            .output()
            .expect("dumpe2fs");
        let head = String::from_utf8_lossy(&o.stdout);
        assert!(head.contains("needs_recovery"), "{head}");
        let start = head
            .lines()
            .find_map(|l| l.strip_prefix("Journal start:"))
            .map(str::trim);
        eprintln!("kernel journal start: {start:?}");

        let fs = open(&copy, usize::MAX).expect("replay");
        assert_eq!(fs.read_file_all("/k59", 1 << 20).expect("read"), content);
        assert_eq!(fs.list("/sub3").expect("list").len(), 200);
        drop(fs);
        check(&copy, "after replaying the kernel's journal");
        let _ = std::fs::remove_file(copy);
    }
}
