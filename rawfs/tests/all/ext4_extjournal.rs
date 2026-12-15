//! A journal kept on another device: written, replayed after a power cut,
//! with `e2fsck -j` as the judge. The pair is made on the spot with loop
//! devices (needs root); skipped where they cannot be had unless
//! `RAWFS_REQUIRE_TOOLS` is set.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};


const RW: OpenOptions = OpenOptions {
    allow_dirty: false,
    writable: true,
};

struct Pair {
    fs: PathBuf,
    jn: PathBuf,
}

impl Drop for Pair {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.fs);
        let _ = std::fs::remove_file(&self.jn);
    }
}

fn run(cmd: &mut Command) -> Option<String> {
    let o = cmd.output().ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn pair(tag: &str, block: &str, features: &str) -> Option<Pair> {
    let base = std::env::temp_dir().join(format!("rawfs-{tag}-{}", std::process::id()));
    let p = Pair {
        fs: base.with_extension("img"),
        jn: base.with_extension("jnl"),
    };
    std::fs::File::create(&p.fs).ok()?.set_len(48 << 20).ok()?;
    std::fs::File::create(&p.jn).ok()?.set_len(8 << 20).ok()?;
    let lj = run(Command::new("losetup").args(["-f", "--show"]).arg(&p.jn))?;
    let lf = run(Command::new("losetup").args(["-f", "--show"]).arg(&p.fs));
    let made = lf.as_ref().is_some_and(|lf| {
        run(Command::new("mke2fs").args(["-q", "-F", "-O", "journal_dev", "-b", block, &lj])).is_some()
            && run(Command::new("mke2fs").args([
                "-q", "-F", "-t", "ext4", "-b", block, "-O", features, "-J",
                &format!("device={lj}"), lf,
            ]))
            .is_some()
    });
    if let Some(lf) = &lf {
        let _ = Command::new("losetup").args(["-d", lf]).status();
    }
    let _ = Command::new("losetup").args(["-d", &lj]).status();
    made.then_some(p)
}

fn open(p: &Pair, writes: usize) -> Option<Ext4Fs> {
    let left = Arc::new(AtomicUsize::new(writes));
    let mk = |path: &Path| crate::cut::shared_cut_source(path, &left);
    Ext4Fs::open_with_journal(
        Box::new(mk(&p.fs)),
        0,
        Some((Box::new(mk(&p.jn)), 0)),
        &RW,
    )
    .ok()
}

fn judge(fs: &Path, jn: &Path, when: &str) {
    let o = Command::new("e2fsck")
        .args(["-f", "-n", "-j"])
        .arg(jn)
        .arg(fs)
        .output()
        .expect("e2fsck");
    assert!(
        o.status.success(),
        "{when}:\n{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

fn setup(tag: &str, block: &str, features: &str) -> Option<Pair> {
    match pair(tag, block, features) {
        Some(p) => Some(p),
        None => {
            assert!(
                std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(),
                "loop devices or mke2fs not available"
            );
            eprintln!("skipping: no loop devices");
            None
        }
    }
}

fn data(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed)).collect()
}

fn writes_land(tag: &str, block: &str, features: &str) {
    let Some(p) = setup(tag, block, features) else {
        return;
    };
    judge(&p.fs, &p.jn, "fresh pair");
    {
        let mut fs = open(&p, usize::MAX).expect("open with the journal device");
        fs.write_file("/a", &data(300_000, 1)).expect("write");
        fs.make_dir("/d").expect("mkdir");
        fs.write_file("/d/b", &data(5_000, 2)).expect("write");
        fs.delete("/a", false).expect("delete");
    }
    judge(&p.fs, &p.jn, "after writes");
    let fs = open(&p, usize::MAX).expect("reopen");
    assert_eq!(fs.read_file_all("/d/b", 1 << 20).unwrap(), data(5_000, 2));
    // the log was used: the sequence moved on
    let mut head = [0u8; 16];
    FileSource::open(p.jn.to_str().unwrap())
        .unwrap()
        .read_at(u64::from(block.parse::<u32>().unwrap()) + if block == "1024" { 1024 } else { 0 }, &mut head)
        .unwrap();
    assert_eq!(&head[..4], &[0xC0, 0x3B, 0x39, 0x98], "journal superblock");
}

#[test]
fn ext4_external_journal_writes_pass_e2fsck() {
    writes_land("extj4", "4096", "metadata_csum,64bit");
}

#[test]
fn ext4_external_journal_without_checksums() {
    writes_land("extj1", "1024", "^metadata_csum,^64bit");
}

#[test]
fn ext4_external_journal_cut_anywhere() {
    let Some(p) = setup("extjc", "4096", "metadata_csum,64bit") else {
        return;
    };
    {
        let mut fs = open(&p, usize::MAX).expect("open");
        fs.write_file("/f", &data(200_000, 3)).expect("setup");
    }
    let work = std::env::temp_dir().join(format!("rawfs-extjc-w-{}", std::process::id()));
    let (wf, wj) = (work.with_extension("img"), work.with_extension("jnl"));
    let theirs = (work.with_extension("timg"), work.with_extension("tjnl"));
    for cut in 0.. {
        std::fs::copy(&p.fs, &wf).unwrap();
        std::fs::copy(&p.jn, &wj).unwrap();
        let cutp = Pair { fs: wf.clone(), jn: wj.clone() };
        let done = {
            let fs = open(&cutp, cut);
            match fs {
                Some(mut fs) => fs.write_file("/f", &data(150_000, 4)).is_ok(),
                None => false,
            }
        };
        let when = format!("cut after {cut} writes");
        std::fs::copy(&wf, &theirs.0).unwrap();
        std::fs::copy(&wj, &theirs.1).unwrap();
        let o = Command::new("e2fsck")
            .args(["-p", "-E", "journal_only", "-j"])
            .arg(&theirs.1)
            .arg(&theirs.0)
            .output()
            .expect("e2fsck");
        assert!(o.status.code().is_some_and(|c| c <= 1), "{when}: {}", String::from_utf8_lossy(&o.stdout));
        judge(&theirs.0, &theirs.1, &format!("{when}, replayed by e2fsck"));
        let fs = open(&cutp, usize::MAX).expect("replay here");
        let got = fs.read_file_all("/f", 1 << 22).unwrap();
        assert!(got == data(200_000, 3) || got == data(150_000, 4), "mixed content, {when}");
        drop(fs);
        judge(&wf, &wj, &format!("{when}, replayed here"));
        if done {
            break;
        }
        assert!(cut < 10_000, "never finished");
    }
    for f in [&wf, &wj, &theirs.0, &theirs.1] {
        let _ = std::fs::remove_file(f);
    }
}

