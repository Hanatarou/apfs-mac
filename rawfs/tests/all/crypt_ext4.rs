//! fscrypt on ext4: images made by the Linux kernel (policy v1 and v2,
//! AES-256-XTS / AES-256-CBC-CTS, IV_INO_LBLK_64 and _32), read with raw
//! keys; locked folders show placeholders and refuse reads; wrong keys are
//! refused without changing anything.

use crate::crypt_common::*;
use rawfscore::disk::FileSource;
use rawfscore::fs_core::{FileSystem, FsError};
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};

fn open(img: &str) -> Option<Ext4Fs> {
    let p = fixture(img)?;
    let src = FileSource::open(p.to_str().unwrap()).unwrap();
    Some(Ext4Fs::open(Box::new(src), 0, &OpenOptions::default()).expect("open"))
}

fn run(img: &str, man: &str) {
    let (Some(mut fs), Some(m)) = (open(img), manifest(man)) else {
        return;
    };
    let link = |fs: &Ext4Fs, p: &str| fs.read_symlink(p).ok();
    // The links need the concrete type: check them once the folder is open.
    run_locked_and_unlock(&mut fs, &m, |fs, d| {
        let l = |p: &str| link(fs, p);
        check_folder(fs, d, &l)
    });
}

#[test]
fn crypt_ext4_v1_and_v2_4k() {
    run("ext4-crypt.img", "ext4-crypt.manifest");
}

#[test]
fn crypt_ext4_1k_blocks() {
    run("ext4-crypt-1k.img", "ext4-crypt-1k.manifest");
}

#[test]
fn crypt_ext4_iv_ino_lblk() {
    run("ext4-crypt-ino.img", "ext4-crypt-ino.manifest");
}

#[test]
fn crypt_ext4_passphrase_of_e4crypt() {
    let (Some(mut fs), Some(d)) = (open("ext4-crypt-pw.img"), fixture("ext4-crypt-pw.desc")) else {
        return;
    };
    let desc = std::fs::read_to_string(d).unwrap();
    let part = format!("fscrypt:v1:{}", desc.trim());
    let l = fs.locked();
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].id, part);
    assert_eq!(l[0].accepts, rawfscore::fs_core::SecretKind::Either);
    for bad in [
        "wrong horse",
        "correct horse battery ",
        "Correct horse battery",
    ] {
        assert!(
            matches!(fs.unlock(&part, bad), Err(FsError::WriteRefused(_))),
            "{bad}"
        );
    }
    assert_eq!(fs.locked().len(), 1);
    fs.unlock(&part, "correct horse battery").unwrap();
    assert!(fs.locked().is_empty());
    assert_eq!(
        fs.read_file_all("/secret/note.txt", 1 << 20).unwrap(),
        b"passphrase file\n"
    );
    assert_eq!(
        fs.read_file_all("/secret/sub/in.txt", 1 << 20).unwrap(),
        b"inner\n"
    );
}

#[test]
fn crypt_ext4_fuzzed_headers_never_panic() {
    // Damaged inodes, contexts and directory blocks of an encrypted volume:
    // listing and reading may fail, never panic or loop.
    let (Some(p), Some(m)) = (fixture("ext4-crypt.img"), manifest("ext4-crypt.manifest")) else {
        return;
    };
    let img = std::fs::read(p).unwrap();
    let mut rng = 0x1234_5678_9abc_def0u64;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    for round in 0..40 {
        let mut b = img.clone();
        // Flip bytes in the metadata area (first MiB holds the tables and
        // the first directories) and in random places.
        for _ in 0..30 {
            let at = if round % 2 == 0 {
                (next() % (1 << 20)) as usize
            } else {
                (next() % b.len() as u64) as usize
            };
            b[at] = next() as u8;
        }
        let tmp =
            std::env::temp_dir().join(format!("rawfs-crypt-fz-{}-{round}.img", std::process::id()));
        std::fs::write(&tmp, &b).unwrap();
        if let Ok(src) = FileSource::open(tmp.to_str().unwrap())
            && let Ok(mut fs) = Ext4Fs::open(Box::new(src), 0, &OpenOptions::default())
        {
            for d in &m.folders {
                let _ = fs.locked();
                let _ = fs.unlock(&d.part, &d.key_hex);
                if let Ok(kids) = fs.list(&d.path) {
                    for k in kids.iter().take(20) {
                        let p = format!("{}/{}", d.path, k.name);
                        let _ = fs.read_file_all(&p, 1 << 22);
                        let _ = fs.read_symlink(&p);
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&tmp);
    }
}
