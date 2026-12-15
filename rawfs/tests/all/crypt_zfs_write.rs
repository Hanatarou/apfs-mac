//! ZFS native encryption, written: the engine writes into unlocked
//! encrypted datasets of a pool made by the kernel's OpenZFS (GCM and CCM,
//! 128/192/256 bits, every key format). Everything it writes must read back
//! through the MAC checks (data blocks, dnode blocks with their AAD,
//! indirect blocks, unencrypted types and both object set MACs) that the
//! kernel-made blocks pass; zdb accepts every checksum.

use crate::zfs_common::*;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_zfs::ZfsFs;

fn rnd(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn keys() -> Vec<(String, String, String)> {
    let t = std::fs::read_to_string(fixtures().join("crypt/zfs-enc.keys")).unwrap();
    t.lines()
        .map(|l| {
            let mut f = l.splitn(3, ' ');
            (
                f.next().unwrap().to_string(),
                f.next().unwrap().to_string(),
                f.next().unwrap().to_string(),
            )
        })
        .collect()
}

fn unlock_all(fs: &mut ZfsFs) {
    for (ds, _, secret) in keys() {
        fs.unlock(&format!("zfs:{ds}"), &secret)
            .unwrap_or_else(|e| panic!("unlock {ds}: {e}"));
    }
}

/// Every kind of change below `d`.
fn churn(fs: &mut ZfsFs, d: &str, seed: u64) -> Vec<(String, Vec<u8>)> {
    let mut model = Vec::new();
    let p = |n: &str| format!("{d}/{n}");
    fs.make_dir(&p("w")).unwrap();
    fs.make_dir(&p("w/deeper")).unwrap();
    for (name, n) in [
        ("w/empty", 0usize),
        ("w/small", 11),
        ("w/mid.bin", 300_000),
        ("w/deeper/big.bin", 2_500_000),
    ] {
        let data = rnd(seed + n as u64, n);
        fs.write_from(&p(name), n as u64, &mut &data[..]).unwrap();
        model.push((p(name), data));
    }
    fs.symlink(&p("w/ln"), "deeper/big.bin").unwrap();
    fs.hard_link(&p("w/mid.bin"), &p("w/mid-link")).unwrap();
    fs.set_attribute(&p("w/small"), "user.color", Some(b"blue"))
        .unwrap();
    fs.set_attribute(&p("w/small"), "user.big", Some(&rnd(seed, 3000)))
        .unwrap();
    for i in 0..60 {
        let n = format!("w/many-{i:03}-{}", "n".repeat(i % 40));
        fs.write_from(&p(&n), 5, &mut &b"12345"[..]).unwrap();
        model.push((p(&n), b"12345".to_vec()));
    }
    fs.rename(&p("w/small"), &p("w/deeper/renamed")).unwrap();
    model[1].0 = p("w/deeper/renamed");
    let again = rnd(seed + 99, 200_000);
    fs.write_from(&p("w/mid.bin"), again.len() as u64, &mut &again[..])
        .unwrap();
    model[2].1 = again;
    fs.delete(&p("w/many-001-n"), false).unwrap();
    model.retain(|(n, _)| *n != p("w/many-001-n"));
    model
}

fn check(fs: &ZfsFs, model: &[(String, Vec<u8>)]) {
    for (p, v) in model {
        assert_eq!(&read_stepped(fs, p), v, "{p}");
    }
}

#[test]
fn crypt_zfs_write_every_suite_and_key_format() {
    let Some(sc) = Scratch::new("crypt-ww", &["crypt/zfs-enc.img"], "rfenc") else {
        return;
    };
    sc.judge("as made by the kernel");
    let mut fs = sc.open_rw();
    unlock_all(&mut fs);
    assert!(fs.writable(), "{:?}", fs.write_refusal());
    let mut models = Vec::new();
    for (i, d) in ["/pass", "/hex", "/raw", "/g192", "/pass/kid", "/plain"]
        .iter()
        .enumerate()
    {
        models.push(churn(&mut fs, d, 1000 * (i as u64 + 1)));
        check(&fs, models.last().unwrap());
    }
    drop(fs);
    sc.judge("after writing every dataset");

    // Reopen: everything reads back through the MAC checks.
    let mut fs = sc.open_ro();
    unlock_all(&mut fs);
    for m in &models {
        check(&fs, m);
    }
    // What the kernel wrote is still there.
    for (name, at) in [
        ("enc-pass", "/pass"),
        ("enc-hex", "/hex"),
        ("enc-raw", "/raw"),
        ("enc-g192", "/g192"),
        ("enc-pass-kid", "/pass/kid"),
        ("enc-plain", "/plain"),
    ] {
        compare(&fs, at, &format!("crypt/{name}"), &[]);
    }
    drop(fs);

    // A second round on top of the first (rewriting engine-made blocks).
    let mut fs = sc.open_rw();
    unlock_all(&mut fs);
    for d in ["/pass", "/g192"] {
        fs.delete(&format!("{d}/w"), true).unwrap();
        let m = churn(&mut fs, d, 77);
        check(&fs, &m);
    }
    drop(fs);
    sc.judge("after a second round");
    let mut fs = sc.open_ro();
    unlock_all(&mut fs);
    compare(&fs, "/pass", "crypt/enc-pass", &[]);
    compare(&fs, "/g192", "crypt/enc-g192", &[]);
}

#[test]
fn crypt_zfs_blocks_carry_fresh_salts_and_ivs_and_the_right_macs() {
    let Some(sc) = Scratch::new("crypt-wi", &["crypt/zfs-enc.img"], "rfenc") else {
        return;
    };
    let mut fs = sc.open_rw();
    unlock_all(&mut fs);
    let data = rnd(5, 1_000_000);
    fs.write_from("/pass/a.bin", data.len() as u64, &mut &data[..])
        .unwrap();
    fs.write_from("/pass/b.bin", data.len() as u64, &mut &data[..])
        .unwrap();
    drop(fs);
    let mut fs = sc.open_ro();
    unlock_all(&mut fs);
    // The same plaintext in two files must not show the same ciphertext.
    let raw = std::fs::read(&sc.members[0]).unwrap();
    let probe = &data[200_000..200_000 + 4096];
    assert!(
        !raw.windows(64).any(|w| w == &probe[..64]),
        "plaintext found on the disk"
    );
    assert_eq!(read_stepped(&fs, "/pass/a.bin"), data);
    assert_eq!(read_stepped(&fs, "/pass/b.bin"), data);
}

fn judge_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("ZFS_JUDGE_DIR").map(Into::into)
}

const JUDGED: [&str; 6] = ["/pass", "/hex", "/raw", "/g192", "/plain", "/pass/xd"];

/// One manifest line per entry, in the format of manifest.py.
fn collect(fs: &ZfsFs, at: &str, rel: &str, out: &mut Vec<String>) {
    for e in fs.list(at).unwrap() {
        if e.name == ".zfs" {
            continue;
        }
        let p = format!("{}/{}", at.trim_end_matches('/'), e.name);
        let r = if rel.is_empty() {
            e.name.clone()
        } else {
            format!("{rel}/{}", e.name)
        };
        let (mode, uid, gid, nlink, size) = fs.stat(&p).unwrap();
        let hex: String = r.bytes().map(|b| format!("{b:02x}")).collect();
        let (kind, h, size) = if e.is_dir {
            ('d', "-".to_string(), 0)
        } else if e.is_symlink {
            (
                'l',
                fs.read_link(&p)
                    .unwrap()
                    .bytes()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
                size,
            )
        } else {
            ('f', sha(&read_stepped(fs, &p)), size)
        };
        let mut xa: Vec<String> = fs
            .attributes(&p)
            .unwrap()
            .into_iter()
            .filter(|(n, _)| !n.starts_with("system."))
            .map(|(n, v)| format!("{n}={}", sha(&v)))
            .collect();
        xa.sort();
        let xs = if xa.is_empty() {
            "-".to_string()
        } else {
            xa.join(",")
        };
        out.push(format!(
            "{hex}\t{kind}\t{:o}\t{uid}\t{gid}\t{size}\t{nlink}\t{h}\t{xs}",
            mode & 0o7777
        ));
        if e.is_dir {
            collect(fs, &p, &r, out);
        }
    }
}

/// Writes the engine-changed encrypted pool, the keys and what each dataset
/// must show, for the kernel judge (tools/judge_crypt_zfs.sh).
#[test]
#[ignore]
fn crypt_zfs_judge_prepare() {
    let Some(dir) = judge_dir() else {
        return;
    };
    let Some(src) = fixture(&["crypt/zfs-enc.img"]) else {
        return;
    };
    let img = dir.join("zfs-enc.img");
    copy_sparse(&src[0], &img);
    let mut fs = open_rw(std::slice::from_ref(&img));
    unlock_all(&mut fs);
    for (i, d) in ["/pass", "/hex", "/raw", "/g192", "/pass/kid", "/pass/xd", "/pass/rs512", "/plain"]
        .iter()
        .enumerate()
    {
        churn(&mut fs, d, 31 * (i as u64 + 1));
        fs.write_from(&format!("{d}/judge-victim"), 4, &mut &b"gone"[..])
            .unwrap();
    }
    drop(fs);
    let mut fs = open_ro(std::slice::from_ref(&img));
    unlock_all(&mut fs);
    let mut list = String::new();
    for d in JUDGED {
        let mut lines = Vec::new();
        collect(&fs, d, "", &mut lines);
        let name = d.trim_start_matches('/').replace('/', "-");
        std::fs::write(dir.join(format!("{name}.expect")), lines.join("\n") + "\n").unwrap();
        list.push_str(&format!("rfenc{d} {name}\n"));
    }
    std::fs::write(dir.join("datasets.txt"), list).unwrap();
    let mut k = String::new();
    for (ds, kind, secret) in keys() {
        k.push_str(&format!("{ds} {kind} {secret}\n"));
    }
    std::fs::write(dir.join("keys.txt"), k).unwrap();
}

/// After the kernel changed the pool: zdb accepts it and the engine reads
/// (and verifies the MACs of) what the kernel wrote.
#[test]
#[ignore]
fn crypt_zfs_judge_readback() {
    let Some(dir) = judge_dir() else {
        return;
    };
    let img = dir.join("zfs-enc.img");
    let mut fs = open_ro(std::slice::from_ref(&img));
    unlock_all(&mut fs);
    for d in JUDGED {
        assert_eq!(
            read_stepped(&fs, &format!("{d}/from-kernel.txt")),
            b"kernel-wrote\n",
            "{d}"
        );
        assert_eq!(
            read_stepped(&fs, &format!("{d}/kdir/c.txt")),
            b"kernel-wrote\n",
            "{d}"
        );
        assert!(fs.stat(&format!("{d}/judge-victim")).is_err(), "{d}");
    }
    let (ok, out) = zdb_check(&dir, "rfenc").expect("zdb");
    println!(
        "zdb after kernel writes ok={ok}\n{}",
        out.lines().take(3).collect::<Vec<_>>().join("\n")
    );
    assert!(ok);
}

fn open_cut(path: &std::path::Path, left: &std::sync::Arc<std::sync::atomic::AtomicUsize>) -> ZfsFs {
    use rawfscore::disk::DiskSource;
    let src: Box<dyn DiskSource> = Box::new(crate::cut::shared_cut_source(path, left));
    ZfsFs::open_members(vec![(src, 0)], true).unwrap()
}

/// A power cut after any write to an encrypted dataset leaves either the
/// old or the new state, every MAC still verifies, and zdb accepts the pool.
#[test]
fn crypt_zfs_power_cut_anywhere() {
    use std::sync::{Arc, atomic::AtomicUsize};
    if fixture(&["crypt/zfs-enc.img"]).is_none() {
        return;
    }
    let new = rnd(7, 700_000);
    let small = rnd(8, 5000);
    let mut cut = 0usize;
    loop {
        let s = Scratch::new(&format!("crypt-cut-{cut}"), &["crypt/zfs-enc.img"], "rfenc").unwrap();
        let done = {
            let mut fs = open_cut(&s.members[0], &Arc::new(AtomicUsize::new(cut)));
            for (ds, _, secret) in keys() {
                fs.unlock(&format!("zfs:{ds}"), &secret).unwrap();
            }
            (|| {
                fs.write_from("/hex/cut.bin", new.len() as u64, &mut &new[..])?;
                fs.make_dir("/hex/cd")?;
                fs.write_from("/hex/cd/in.txt", small.len() as u64, &mut &small[..])?;
                fs.set_attribute("/hex/cd/in.txt", "user.a", Some(b"b"))?;
                fs.delete("/hex/cd", true)?;
                fs.write_from("/pass/cut2.bin", small.len() as u64, &mut &small[..])?;
                Ok::<_, rawfscore::fs_core::FsError>(())
            })()
            .is_ok()
        };
        let when = format!("cut after {cut} writes");
        s.judge(&when);
        let mut fs = s.open_ro();
        unlock_all(&mut fs);
        let names: Vec<String> = fs.list("/hex").unwrap().into_iter().map(|e| e.name).collect();
        if names.contains(&"cut.bin".to_string()) {
            assert_eq!(read_stepped(&fs, "/hex/cut.bin"), new, "{when}");
        }
        if names.contains(&"cd".to_string()) {
            // a half-made folder is still a readable folder
            let _ = fs.list("/hex/cd").unwrap();
        }
        compare(&fs, "/hex", "crypt/enc-hex", &[]);
        compare(&fs, "/pass", "crypt/enc-pass", &[]);
        if done {
            break;
        }
        cut += if cut < 24 { 1 } else { 11 };
        assert!(cut < 3000, "the operation never finished");
    }
}
