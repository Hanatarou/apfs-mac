//! Kernel judge for fscrypt+casefold writes (tools/judge_crypt.sh).
//! `crypt_judge_prepare` makes the engine write into the kernel's encrypted
//! and casefolded folders (ext4 and F2FS) and records what it sees through
//! the key; the VM mounts the images, loads the key with the kernel's own
//! ioctl, and compares every name and every byte, finds the names by other
//! spellings, creates and deletes files, and runs fsck.
//! `crypt_judge_readback` reads the kernel's changes back.

use std::path::{Path, PathBuf};

use crate::crypt_common::{fixture, sha256};
use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};
use rawfscore::fs_f2fs::F2fsFs;

fn dir() -> Option<PathBuf> {
    std::env::var_os("CRYPT_JUDGE_DIR").map(PathBuf::from)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn key_of(manifest: &str) -> (String, String) {
    let text = std::fs::read_to_string(fixture(manifest).expect("manifest")).unwrap();
    for l in text.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f[0] == "#key" {
            return (format!("fscrypt:{}", f[2]), f[3].to_string());
        }
    }
    panic!("no key in {manifest}");
}

/// One line per entry: hex path, kind, size, sha256 (names that are not
/// valid UTF-8 cannot be spelled through the API and are left out).
fn walk(fs: &dyn FileSystem, at: &str, out: &mut Vec<String>) {
    for e in fs.list(at).unwrap() {
        if e.name.contains('\u{fffd}') || e.name.starts_with("<encrypted name") {
            continue;
        }
        let p = format!("{}/{}", at.trim_end_matches('/'), e.name);
        if e.is_dir {
            out.push(format!("{}\td\t0\t-", hex(p.as_bytes())));
            walk(fs, &p, out);
        } else if !e.is_symlink {
            let d = fs.read_file_all(&p, 1 << 28).unwrap();
            out.push(format!("{}\tf\t{}\t{}", hex(p.as_bytes()), d.len(), sha256(&d)));
        }
    }
}

fn body(i: usize) -> Vec<u8> {
    format!("body {i}\n").repeat(1 + i % 700).into_bytes()
}

const NAMES: [&str; 6] = [
    "Novo.TXT",
    "Café-ÓTIMO.txt",
    "Ωmega-ΣΑΣ.dat",
    "Ǆ-digraph.txt",
    "日本-新しい.txt",
    "Zürich Straße 12.txt",
];

fn copy_to(dir: &Path, img: &str) -> PathBuf {
    let to = dir.join(img);
    std::fs::copy(fixture(img).expect(img), &to).unwrap();
    to
}

#[test]
#[ignore]
fn crypt_judge_prepare() {
    let Some(dir) = dir() else {
        return;
    };
    std::fs::create_dir_all(&dir).unwrap();
    // ext4
    {
        let p = copy_to(&dir, "ext4-crypt-cf.img");
        let (part, key) = key_of("ext4-crypt-cf.manifest");
        let mut fs = Ext4Fs::open(
            Box::new(FileSource::open_rw(p.to_str().unwrap()).unwrap()),
            0,
            &OpenOptions { allow_dirty: false, writable: true },
        )
        .unwrap();
        fs.unlock(&part, &key).unwrap();
        for d in ["/cf", "/cf/Sub", "/cf/Many", "/cf/Big"] {
            for (i, n) in NAMES.iter().enumerate() {
                fs.write_file(&format!("{d}/{n}"), &body(i)).unwrap();
            }
            fs.make_dir(&format!("{d}/Pasta Nova")).unwrap();
            fs.write_file(&format!("{d}/Pasta Nova/Dentro.TXT"), b"inside\n").unwrap();
        }
        for i in 0..400 {
            let n = if i % 2 == 0 { "NOVO-" } else { "novo-" };
            fs.write_file(&format!("/cf/{n}{i:04}.bin"), &body(i)).unwrap();
        }
        fs.rename("/cf/Novo.TXT", "/cf/Sub/Movido.txt").unwrap();
        fs.delete("/cf/novo-0001.bin", false).unwrap();
        fs.delete("/cf/Many/File-0003.TXT", false).unwrap();
        drop(fs);
        let fs = Ext4Fs::open(
            Box::new(FileSource::open(p.to_str().unwrap()).unwrap()),
            0,
            &OpenOptions { allow_dirty: false, writable: false },
        )
        .unwrap();
        let mut fs = fs;
        fs.unlock(&part, &key).unwrap();
        let mut lines = vec![format!("#key\t{key}")];
        walk(&fs, "/cf", &mut lines);
        std::fs::write(dir.join("ext4-crypt-cf.expect"), lines.join("\n") + "\n").unwrap();
    }
    // F2FS
    {
        let p = copy_to(&dir, "f2fs-crypt-cf.img");
        let (part, key) = key_of("f2fs-crypt-cf.manifest");
        let mut fs = F2fsFs::open(Box::new(FileSource::open_rw(p.to_str().unwrap()).unwrap()), 0, true).unwrap();
        fs.unlock(&part, &key).unwrap();
        let put = |fs: &mut F2fsFs, p: &str, d: &[u8]| fs.write_from(p, d.len() as u64, &mut &d[..]).unwrap();
        for d in ["/cf", "/cf/Sub", "/cf/Many", "/cf/Big"] {
            for (i, n) in NAMES.iter().enumerate() {
                put(&mut fs, &format!("{d}/{n}"), &body(i));
            }
            fs.make_dir(&format!("{d}/Pasta Nova")).unwrap();
            put(&mut fs, &format!("{d}/Pasta Nova/Dentro.TXT"), b"inside\n");
        }
        for i in 0..400 {
            let n = if i % 2 == 0 { "NOVO-" } else { "novo-" };
            put(&mut fs, &format!("/cf/{n}{i:04}.bin"), &body(i));
        }
        fs.rename("/cf/Novo.TXT", "/cf/Sub/Movido.txt").unwrap();
        fs.delete("/cf/novo-0001.bin", false).unwrap();
        fs.delete("/cf/Many/File-0003.TXT", false).unwrap();
        drop(fs);
        let mut fs = F2fsFs::open(Box::new(FileSource::open(p.to_str().unwrap()).unwrap()), 0, false).unwrap();
        fs.unlock(&part, &key).unwrap();
        let mut lines = vec![format!("#key\t{key}")];
        walk(&fs, "/cf", &mut lines);
        std::fs::write(dir.join("f2fs-crypt-cf.expect"), lines.join("\n") + "\n").unwrap();
    }
}

/// The kernel created /cf/KERNEL-Neu.txt (content "from the kernel\n") and
/// /cf/Kdir/inner.txt, and removed /cf/Many/NOVO-0100.bin... read back.
#[test]
#[ignore]
fn crypt_judge_readback() {
    let Some(dir) = dir() else {
        return;
    };
    let want = b"from the kernel\n".to_vec();
    {
        let p = dir.join("ext4-crypt-cf.img");
        let (part, key) = key_of("ext4-crypt-cf.manifest");
        let mut fs = Ext4Fs::open(
            Box::new(FileSource::open(p.to_str().unwrap()).unwrap()),
            0,
            &OpenOptions { allow_dirty: false, writable: false },
        )
        .unwrap();
        fs.unlock(&part, &key).unwrap();
        assert_eq!(fs.read_file_all("/cf/KERNEL-neu.TXT", 1 << 20).unwrap(), want);
        assert_eq!(fs.read_file_all("/cf/kdir/INNER.txt", 1 << 20).unwrap(), want);
        assert!(fs.lookup("/cf/Sub/DEEP/Z.txt").is_err(), "removed by the kernel");
    }
    {
        let p = dir.join("f2fs-crypt-cf.img");
        let (part, key) = key_of("f2fs-crypt-cf.manifest");
        let mut fs = F2fsFs::open(Box::new(FileSource::open(p.to_str().unwrap()).unwrap()), 0, false).unwrap();
        fs.unlock(&part, &key).unwrap();
        assert_eq!(fs.read_file_all("/cf/KERNEL-neu.TXT", 1 << 20).unwrap(), want);
        assert_eq!(fs.read_file_all("/cf/kdir/INNER.txt", 1 << 20).unwrap(), want);
        assert!(fs.lookup("/cf/Sub/DEEP/Z.txt").is_err(), "removed by the kernel");
    }
}
