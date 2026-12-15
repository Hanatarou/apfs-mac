//! ZFS native encryption: a pool made by the Linux kernel's OpenZFS with
//! datasets in every key format (passphrase, hex, raw) and suite (CCM and
//! GCM, 128/192/256 bits), a child dataset, a snapshot and a plain dataset.
//! Read only; wrong keys are refused; fuzzed pools never panic.

use crate::zfs_common::*;
use rawfscore::disk::FileSource;
use rawfscore::fs_core::{FileSystem, FsError, SecretKind};
use rawfscore::fs_zfs::ZfsFs;

fn keys() -> Option<Vec<(String, String, String)>> {
    let p = fixtures().join("crypt/zfs-enc.keys");
    let t = std::fs::read_to_string(p).ok()?;
    Some(
        t.lines()
            .map(|l| {
                let mut f = l.splitn(3, ' ');
                (
                    f.next().unwrap().to_string(),
                    f.next().unwrap().to_string(),
                    f.next().unwrap().to_string(),
                )
            })
            .collect(),
    )
}

fn open() -> Option<ZfsFs> {
    let p = fixtures().join("crypt/zfs-enc.img");
    if !p.exists() || keys().is_none() {
        eprintln!("skipping: crypt/zfs-enc.img missing (run tools/make_crypt_zfs_linux.sh)");
        return None;
    }
    let src = FileSource::open(p.to_str().unwrap()).unwrap();
    Some(ZfsFs::open_members(vec![(Box::new(src), 0)], false).expect("open"))
}

/// The manifests of the crypt fixtures live in fixtures/crypt.
fn man(name: &str) -> String {
    format!("crypt/{name}")
}

#[test]
fn crypt_zfs_locked_then_unlocked() {
    let Some(mut fs) = open() else { return };
    let ks = keys().unwrap();
    let locked = fs.locked();
    let ids: Vec<&str> = locked.iter().map(|l| l.id.as_str()).collect();
    for (ds, ..) in &ks {
        assert!(
            ids.contains(&format!("zfs:{ds}").as_str()),
            "{ds} in {ids:?}"
        );
    }
    assert_eq!(locked.len(), ks.len(), "only the encryption roots: {ids:?}");
    for l in &locked {
        let want = if ks
            .iter()
            .any(|(d, k, _)| format!("zfs:{d}") == l.id && k == "passphrase")
        {
            SecretKind::Passphrase
        } else {
            SecretKind::RawKey
        };
        assert_eq!(l.accepts, want, "{}", l.id);
    }
    // Locked datasets are listed in their parent but refuse to open.
    for sub in ["/pass", "/pass/kid", "/hex", "/raw", "/g192"] {
        match fs.list(sub) {
            Err(FsError::Unsupported(_)) => {}
            // A locked root still shows its child datasets and .zfs (names not encrypted),
            // and nothing else.
            Ok(v) => assert!(v.iter().all(|e| e.inode == 0 && e.is_dir), "{sub}: {v:?}"),
            Err(e) => panic!("{sub}: {e}"),
        }
    }
    assert!(fs.list("/plain").is_ok());
    // Wrong secrets change nothing.
    for (ds, kind, _) in &ks {
        let id = format!("zfs:{ds}");
        let bad: Vec<String> = if kind == "passphrase" {
            vec!["wrong passphrase!".into(), "short".into(), String::new()]
        } else {
            vec![
                "00".repeat(32),
                "zz".repeat(32),
                "ab".repeat(31),
                String::new(),
            ]
        };
        for b in bad {
            match fs.unlock(&id, &b) {
                Err(FsError::WriteRefused(_)) => {}
                other => panic!("{ds}: wrong secret must be WriteRefused, got {other:?}"),
            }
        }
    }
    assert_eq!(fs.locked().len(), ks.len());
    assert!(
        fs.list("/pass/kid")
            .map(|v| v.iter().all(|e| e.inode == 0))
            .unwrap_or(true)
    );
    // Right secrets.
    let mut n = 0;
    for (i, (ds, _, secret)) in ks.iter().enumerate() {
        fs.unlock(&format!("zfs:{ds}"), secret)
            .unwrap_or_else(|e| panic!("unlock {ds}: {e}"));
        assert_eq!(fs.locked().len(), ks.len() - i - 1);
        let name = ds.rsplit('/').next().unwrap();
        n += compare(
            &fs,
            &format!("/{name}"),
            &man(&format!(
                "enc-{}",
                if name == "pass" { "pass" } else { name }
            )),
            &[],
        );
    }
    // Inherited children came with their root; each has its own manifest.
    n += compare(&fs, "/pass/kid", &man("enc-pass-kid"), &[]);
    n += compare(&fs, "/pass/xd", &man("enc-pass-xd"), &[]);
    n += compare(&fs, "/pass/rs512", &man("enc-pass-rs512"), &[]);
    // The snapshot is what the dataset held when it was taken.
    n += compare(&fs, "/pass/kid/.zfs/snapshot/s1", &man("enc-pass-kid"), &[]);
    assert!(fs.lookup("/pass/kid/later.txt").is_ok());
    assert!(fs.lookup("/pass/kid/.zfs/snapshot/s1/later.txt").is_err());
    n += compare(&fs, "/plain", &man("enc-plain"), &[]);
    assert!(n > 150, "compared {n} entries");
    assert!(fs.locked().is_empty());
}

#[test]
fn crypt_zfs_locked_datasets_are_never_written() {
    let Some(p) = fixture(&["crypt/zfs-enc.img"]) else {
        return;
    };
    let scratch = Scratch::new("crypt-w", &["crypt/zfs-enc.img"], "rfenc");
    drop(p);
    let Some(sc) = scratch else { return };
    let before = std::fs::read(&sc.members[0]).unwrap();
    let mut fs = sc.open_rw();
    use rawfscore::fs_engine::Engine;
    // Locked: nothing can be written there.
    for d in ["/pass", "/hex", "/raw", "/g192", "/pass/kid"] {
        assert!(
            fs.write_from(&format!("{d}/new"), 1, &mut std::io::Cursor::new(b"x"))
                .is_err(),
            "{d}"
        );
        assert!(fs.make_dir(&format!("{d}/nd")).is_err(), "{d}");
    }
    // Unlocking a dataset opens only that dataset for writing.
    let (ds, _, secret) = keys().unwrap().remove(0);
    fs.unlock(&format!("zfs:{ds}"), &secret).unwrap();
    assert!(
        fs.write_from("/hex/new", 1, &mut std::io::Cursor::new(b"x"))
            .is_err()
    );
    drop(fs);
    assert_eq!(
        std::fs::read(&sc.members[0]).unwrap(),
        before,
        "image untouched"
    );
}

#[test]
fn crypt_zfs_fuzzed_pools_never_panic() {
    let Some(p) = fixture(&["crypt/zfs-enc.img"]) else {
        return;
    };
    let ks = keys().unwrap();
    let base = std::fs::read(&p[0]).unwrap();
    let mut rng = 0x0bad_cafe_dead_beefu64;
    let mut next = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    for round in 0..40 {
        let mut img = base.clone();
        for _ in 0..(1 + round % 30) {
            let off = match next() % 3 {
                0 => (next() % (256 << 10)) as usize,
                1 => (4 << 20) + (next() % (24 << 20)) as usize,
                _ => (next() % img.len() as u64) as usize,
            };
            let len = 1 + (next() % 48) as usize;
            for b in &mut img[off..(off + len).min(base.len())] {
                *b = next() as u8;
            }
        }
        let src = MemSource(img);
        let Ok(mut fs) = ZfsFs::open_members(vec![(Box::new(src), 0)], false) else {
            continue;
        };
        for (ds, _, secret) in &ks {
            let _ = fs.unlock(&format!("zfs:{ds}"), secret);
        }
        for dir in ["/", "/pass", "/pass/kid", "/hex", "/raw", "/g192", "/plain"] {
            if let Ok(list) = fs.list(dir) {
                for e in list.iter().take(12) {
                    let p = format!("{}/{}", dir.trim_end_matches('/'), e.name);
                    let mut b = vec![0u8; 70000];
                    let _ = fs.read_file(&p, 0, &mut b);
                }
            }
        }
    }
}
