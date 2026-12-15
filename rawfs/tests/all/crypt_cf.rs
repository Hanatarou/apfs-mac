//! Folders that are both encrypted and casefolded (fscrypt v2 plus the
//! `casefold` feature). Their entries are indexed by a keyed hash: SipHash-2-4
//! of the casefolded plain name under a key derived from the folder's own
//! nonce. `e2fsck` and `fsck.f2fs` cannot recompute it (they have no key), so
//! they cannot tell a right hash from a wrong one: a name with a wrong hash
//! is simply invisible to the kernel. The proof is therefore the kernel
//! itself: `tools/make_crypt_cf_linux.sh` makes the images in the VM with
//! the kernel's own fscrypt, once, and the engine must reproduce, for every
//! name the kernel stored, the hash the kernel computed.

use crate::crypt_common::{fixture, sha256};
use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};
use std::path::PathBuf;
use std::process::Command;

/// What the VM script recorded about one image.
struct Cf {
    part: String,
    key_hex: String,
    /// (path as bytes, kind, size, sha256)
    items: Vec<(Vec<u8>, char, u64, String)>,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn cf_manifest(name: &str) -> Option<Cf> {
    let text = std::fs::read_to_string(fixture(name)?).ok()?;
    let mut m = Cf {
        part: String::new(),
        key_hex: String::new(),
        items: vec![],
    };
    for l in text.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f[0] == "#key" {
            m.part = format!("fscrypt:{}", f[2]);
            m.key_hex = f[3].to_string();
            continue;
        }
        m.items.push((
            unhex(f[0]),
            f[1].chars().next().unwrap(),
            f[2].parse().unwrap(),
            f[3].to_string(),
        ));
    }
    Some(m)
}

impl Cf {
    /// Entries directly inside `dir` (a path as bytes, without a trailing slash).
    fn children(&self, dir: &[u8]) -> Vec<&(Vec<u8>, char, u64, String)> {
        let mut prefix = dir.to_vec();
        prefix.push(b'/');
        self.items
            .iter()
            .filter(|i| i.0.starts_with(&prefix) && !i.0[prefix.len()..].contains(&b'/'))
            .collect()
    }
}

/// Two tests may copy the same image at once: every copy has its own name.
static UNIQUE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn copy(img: &str) -> Option<PathBuf> {
    let p = fixture(img)?;
    let tmp = std::env::temp_dir().join(format!(
        "rawfs-cf-{}-{}-{}",
        std::process::id(),
        UNIQUE.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        p.file_name()?.to_str()?
    ));
    std::fs::copy(&p, &tmp).ok()?;
    Some(tmp)
}

fn open(p: &PathBuf, writable: bool) -> Ext4Fs {
    let src = if writable {
        FileSource::open_rw(p.to_str().unwrap()).unwrap()
    } else {
        FileSource::open(p.to_str().unwrap()).unwrap()
    };
    Ext4Fs::open(
        Box::new(src),
        0,
        &OpenOptions {
            allow_dirty: false,
            writable,
        },
    )
    .expect("open")
}

const DIRS: [&str; 5] = ["/cf", "/cf/Sub", "/cf/Sub/DEEP", "/cf/Many", "/cf/Big"];

fn assert_hashes(fs: &Ext4Fs, dirs: &[&str]) -> usize {
    let mut total = 0;
    for d in dirs {
        let r = fs
            .verify_dirent_hashes(d)
            .unwrap_or_else(|e| panic!("verify {d}: {e}"));
        assert!(r.bad.is_empty(), "wrong hash in {d}: {:?}", r.bad);
        total += r.checked;
    }
    total
}

/// Every name the kernel stored carries the hash the engine computes: the
/// key derivation (HKDF context 5 over the folder's nonce), the casefold, the
/// SipHash and which half is `hash` and which `minor_hash`.
#[test]
fn ext4_encrypted_casefold_hashes_are_the_kernels() {
    let (Some(p), Some(m)) = (fixture("ext4-crypt-cf.img"), cf_manifest("ext4-crypt-cf.manifest"))
    else {
        return;
    };
    let mut fs = open(&p, false);
    fs.unlock(&m.part, &m.key_hex).expect("unlock");
    let checked = assert_hashes(&fs, &DIRS);
    // every entry of the five folders was compared (a locked or unreadable
    // entry would show as bad, not vanish)
    let want: usize = DIRS
        .iter()
        .map(|d| m.children(d.as_bytes()).len())
        .sum();
    assert_eq!(checked, want, "entries compared");
    assert!(checked > 3600, "compared {checked}");

    // Names and contents read back, and a different spelling finds the same file.
    let mut read = 0;
    for (path, kind, size, sha) in &m.items {
        let Ok(path) = std::str::from_utf8(path) else {
            continue; // not valid UTF-8: the kernel hashes it as opaque bytes
        };
        let e = fs.lookup(path).unwrap_or_else(|e| panic!("lookup {path}: {e}"));
        if *kind == 'f' {
            assert_eq!(e.size, *size, "size of {path}");
            if *size > 0 {
                let d = fs.read_file_all(path, 1 << 30).unwrap();
                assert_eq!(sha256(&d), *sha, "content of {path}");
            }
            read += 1;
        }
    }
    assert!(read > 3000, "read {read}");
    for (a, b) in [
        ("/cf/Hello.TXT", "/cf/HELLO.txt"),
        ("/cf/Straße.txt", "/cf/STRASSE.TXT"),
        ("/cf/Ação.txt", "/cf/AÇÃO.TXT"),
        ("/cf/Many/File-0003.TXT", "/cf/many/FILE-0003.txt"),
        ("/cf/Sub/inner.TXT", "/cf/SUB/INNER.txt"),
    ] {
        assert_eq!(
            fs.lookup(a).unwrap().inode,
            fs.lookup(b).unwrap().inode,
            "{a} and {b} are one name"
        );
    }
}

/// Control: a hash that is wrong is reported (and `e2fsck` does not notice,
/// which is why the check exists).
#[test]
fn ext4_encrypted_casefold_wrong_hash_is_detected() {
    let (Some(p), Some(m)) = (copy("ext4-crypt-cf.img"), cf_manifest("ext4-crypt-cf.manifest"))
    else {
        return;
    };
    // The first real entry of /cf: flip one bit of its stored hash.
    let out = Command::new("debugfs")
        .args(["-R", "bmap /cf 0"])
        .arg(&p)
        .output()
        .expect("debugfs");
    let blk: u64 = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .last()
        .unwrap()
        .parse()
        .unwrap();
    let mut img = std::fs::read(&p).unwrap();
    let base = blk as usize * 4096;
    let mut at = 0usize;
    let mut flipped = false;
    while at + 8 <= 4096 {
        let rec = u16::from_le_bytes([img[base + at + 4], img[base + at + 5]]) as usize;
        let nl = img[base + at + 6] as usize;
        let ino = u32::from_le_bytes(img[base + at..base + at + 4].try_into().unwrap());
        if ino != 0 && !(nl <= 2 && img[base + at + 8] == b'.') {
            let h = base + at + ((8 + nl + 3) & !3);
            img[h] ^= 0x04;
            flipped = true;
            break;
        }
        at += rec;
    }
    assert!(flipped);
    std::fs::write(&p, &img).unwrap();
    let mut fs = open(&p, false);
    fs.unlock(&m.part, &m.key_hex).unwrap();
    let r = fs.verify_dirent_hashes("/cf").unwrap();
    assert_eq!(r.bad.len(), 1, "exactly the damaged entry: {:?}", r.bad);
    assert!(assert_hashes(&fs, &DIRS[1..]) > 3000, "the other folders are fine");
    drop(fs);
    let _ = std::fs::remove_file(&p);
}

/// Writing into the kernel's folders: new names get the hash the kernel
/// would compute, in plain blocks and in folders that had an index (which the
/// writer drops; a linear folder is always valid), and the volume stays clean.
#[test]
fn ext4_encrypted_casefold_writes() {
    let (Some(p), Some(m)) = (copy("ext4-crypt-cf.img"), cf_manifest("ext4-crypt-cf.manifest"))
    else {
        return;
    };
    let mut fs = open(&p, true);
    // Locked: nothing is added.
    assert!(fs.write_file("/cf/zz-locked.txt", b"x").is_err());
    assert!(fs.make_dir("/cf/zz-locked").is_err());
    fs.unlock(&m.part, &m.key_hex).unwrap();

    let body = |i: usize| -> Vec<u8> { format!("body {i}\n").repeat(1 + i % 700).into_bytes() };
    let names = [
        "Novo.TXT",
        "Café-ÓTIMO.txt",
        "Ωmega-ΣΑΣ.dat",
        "Ǆ-digraph.txt",
        "日本-新しい.txt",
        "Zürich Straße 12.txt",
    ];
    for dir in ["/cf", "/cf/Sub", "/cf/Many", "/cf/Big"] {
        for (i, n) in names.iter().enumerate() {
            fs.write_file(&format!("{dir}/{n}"), &body(i)).unwrap();
        }
        fs.make_dir(&format!("{dir}/Pasta Nova")).unwrap();
        fs.write_file(&format!("{dir}/Pasta Nova/Dentro.TXT"), b"inside\n").unwrap();
    }
    // enough new names to grow the folders by blocks
    for i in 0..400 {
        let n = if i % 2 == 0 { "NOVO-" } else { "novo-" };
        fs.write_file(&format!("/cf/{n}{i:04}.bin"), &body(i)).unwrap();
        fs.write_file(&format!("/cf/Many/{n}{i:04}.bin"), b"m").unwrap();
    }
    // a name that folds to an existing one is refused
    assert!(fs.make_dir("/cf/NOVO.txt").is_err());
    assert!(fs.write_file("/cf/Pasta Nova", b"x").is_err());
    // the spelling of a name can change; a name can move; a name can go
    fs.rename("/cf/Novo.TXT", "/cf/NOVO.txt").unwrap();
    fs.rename("/cf/NOVO.txt", "/cf/Sub/Movido.txt").unwrap();
    fs.rename("/cf/Sub/Movido.txt", "/cf/Pasta Nova/Movido.txt").unwrap();
    fs.delete("/cf/novo-0001.bin", false).unwrap();
    fs.delete("/cf/Many/File-0003.TXT", false).unwrap();
    fs.delete("/cf/Many/NOVO-0100.bin", false).unwrap();
    fs.delete("/cf/Pasta Nova", true).unwrap();
    drop(fs);

    crate::verdict::assert_clean("ext4", &p, "encrypted casefolded writes");

    let mut fs = open(&p, false);
    // Without the key every entry, old and new, is a placeholder.
    for k in fs.list("/cf").unwrap() {
        assert!(k.name.starts_with("<encrypted name "), "{}", k.name);
    }
    fs.unlock(&m.part, &m.key_hex).unwrap();
    let checked = assert_hashes(&fs, &["/cf", "/cf/Sub", "/cf/Many", "/cf/Big", "/cf/Sub/DEEP"]);
    assert!(checked > 4000, "compared {checked}");
    assert!(fs.lookup("/cf/Novo.TXT").is_err());
    assert!(fs.lookup("/cf/Pasta Nova").is_err(), "the folder was removed");
    for (i, n) in names.iter().enumerate() {
        for dir in ["/cf", "/cf/Sub", "/cf/Many", "/cf/Big"] {
            if dir == "/cf" && i == 0 {
                continue; // renamed away above
            }
            assert_eq!(
                fs.read_file_all(&format!("{dir}/{n}"), 1 << 20).unwrap(),
                body(i),
                "{dir}/{n}"
            );
        }
    }
    // different spellings reach the new files
    assert_eq!(
        fs.read_file_all("/cf/ZÜRICH STRASSE 12.TXT", 1 << 20).unwrap(),
        body(5)
    );
    assert_eq!(
        fs.read_file_all("/cf/many/NOVO-0002.BIN", 100).unwrap(),
        b"m"
    );
    // and what the kernel stored is untouched
    for (path, kind, size, sha) in &m.items {
        let Ok(path) = std::str::from_utf8(path) else {
            continue;
        };
        if *kind != 'f' || path.ends_with("File-0003.TXT") || path.ends_with("file-0003.txt") {
            continue;
        }
        if *size > 0 {
            assert_eq!(
                sha256(&fs.read_file_all(path, 1 << 30).unwrap()),
                *sha,
                "{path}"
            );
        }
    }
    let _ = std::fs::remove_file(&p);
}


// ---------------------------------------------------------------- F2FS

use rawfscore::fs_engine::Engine;
use rawfscore::fs_f2fs::F2fsFs;

fn open_f2fs(p: &PathBuf, writable: bool) -> F2fsFs {
    let src = if writable {
        FileSource::open_rw(p.to_str().unwrap()).unwrap()
    } else {
        FileSource::open(p.to_str().unwrap()).unwrap()
    };
    F2fsFs::open(Box::new(src), 0, writable).expect("open")
}

fn put(fs: &mut F2fsFs, p: &str, d: &[u8]) {
    fs.write_from(p, d.len() as u64, &mut &d[..])
        .unwrap_or_else(|e| panic!("write {p}: {e}"));
}

fn assert_f2fs_hashes(fs: &F2fsFs, dirs: &[&str]) -> usize {
    let mut total = 0;
    for d in dirs {
        let r = fs
            .verify_dentry_hashes(d)
            .unwrap_or_else(|e| panic!("verify {d}: {e}"));
        assert!(r.bad.is_empty(), "wrong hash in {d}: {:?}", r.bad);
        total += r.checked;
    }
    total
}

/// Every dentry the kernel wrote carries the hash the engine computes (the
/// low 32 bits of the SipHash of the casefolded name), and so does the copy
/// of it that follows the name in the inode.
#[test]
fn f2fs_encrypted_casefold_hashes_are_the_kernels() {
    let (Some(p), Some(m)) = (fixture("f2fs-crypt-cf.img"), cf_manifest("f2fs-crypt-cf.manifest"))
    else {
        return;
    };
    let mut fs = open_f2fs(&p, false);
    fs.unlock(&m.part, &m.key_hex).expect("unlock");
    let checked = assert_f2fs_hashes(&fs, &DIRS);
    let want: usize = DIRS.iter().map(|d| m.children(d.as_bytes()).len()).sum();
    assert_eq!(checked, want, "entries compared");
    assert!(checked > 3600, "compared {checked}");

    let mut read = 0;
    for (path, kind, size, sha) in &m.items {
        let Ok(path) = std::str::from_utf8(path) else {
            continue;
        };
        let e = fs.lookup(path).unwrap_or_else(|e| panic!("lookup {path}: {e}"));
        if *kind == 'f' {
            assert_eq!(e.size, *size, "size of {path}");
            if *size > 0 {
                let d = fs.read_file_all(path, 1 << 30).unwrap();
                assert_eq!(sha256(&d), *sha, "content of {path}");
            }
            read += 1;
        }
    }
    assert!(read > 3000, "read {read}");
    for (a, b) in [
        ("/cf/Hello.TXT", "/cf/HELLO.txt"),
        ("/cf/Straße.txt", "/cf/STRASSE.TXT"),
        ("/cf/Many/File-0003.TXT", "/cf/many/FILE-0003.txt"),
    ] {
        assert_eq!(
            fs.lookup(a).unwrap().inode,
            fs.lookup(b).unwrap().inode,
            "{a} and {b} are one name"
        );
    }
}

/// Control: a wrong hash is reported (fsck.f2fs does not notice).
#[test]
fn f2fs_encrypted_casefold_wrong_hash_is_detected() {
    let (Some(p), Some(m)) = (copy_f2fs("f2fs-crypt-cf.img"), cf_manifest("f2fs-crypt-cf.manifest"))
    else {
        return;
    };
    // Find a dentry block of /cf (the folder is small enough to be inline in
    // its inode or in one block): flip a bit of the hash of the first name by
    // searching for the hash value itself.
    let mut fs = open_f2fs(&p, false);
    fs.unlock(&m.part, &m.key_hex).unwrap();
    let r = fs.verify_dentry_hashes("/cf").unwrap();
    assert!(r.bad.is_empty());
    drop(fs);
    let out = Command::new("dump.f2fs")
        .args(["-i", "4"])
        .arg(&p)
        .output()
        .expect("dump.f2fs");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    // "i_ext/i_addr[0x0] [0x<block> : n]": the folder's first data block
    let blk = text
        .lines()
        .find(|l| l.starts_with("i_addr[0x0]"))
        .and_then(|l| l.split(':').next_back())
        .and_then(|v| v.trim().trim_end_matches(']').trim().parse::<usize>().ok());
    let Some(blk) = blk else {
        // inline folder: nothing to corrupt in a data block
        let _ = std::fs::remove_file(&p);
        return;
    };
    let mut img = std::fs::read(&p).unwrap();
    // dentry block: bitmap (27 bytes), reserved, 214 dentries of 11 bytes
    let base = blk * 4096;
    let mut flipped = false;
    for slot in 0..214usize {
        if img[base + slot / 8] & (1 << (slot % 8)) == 0 {
            continue;
        }
        let d = base + 27 + 1 + slot * 11;
        let ino = u32::from_le_bytes(img[d + 4..d + 8].try_into().unwrap());
        let hash = u32::from_le_bytes(img[d..d + 4].try_into().unwrap());
        if ino != 0 && hash != 0 {
            img[d] ^= 0x04;
            flipped = true;
            break;
        }
    }
    assert!(flipped, "no dentry to damage");
    std::fs::write(&p, &img).unwrap();
    let mut fs = open_f2fs(&p, false);
    fs.unlock(&m.part, &m.key_hex).unwrap();
    let r = fs.verify_dentry_hashes("/cf").unwrap();
    assert_eq!(r.bad.len(), 1, "exactly the damaged entry: {:?}", r.bad);
    drop(fs);
    let _ = std::fs::remove_file(&p);
}

fn copy_f2fs(img: &str) -> Option<PathBuf> {
    let p = fixture(img)?;
    let tmp = std::env::temp_dir().join(format!(
        "rawfs-cff-{}-{}-{}",
        std::process::id(),
        UNIQUE.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        p.file_name()?.to_str()?
    ));
    std::fs::copy(&p, &tmp).ok()?;
    Some(tmp)
}

/// Writing into the kernel's folders: new names get the hash the kernel
/// would compute, in dentry blocks of every level, and fsck.f2fs stays clean.
#[test]
fn f2fs_encrypted_casefold_writes() {
    let (Some(p), Some(m)) = (copy_f2fs("f2fs-crypt-cf.img"), cf_manifest("f2fs-crypt-cf.manifest"))
    else {
        return;
    };
    let mut fs = open_f2fs(&p, true);
    assert!(fs.write_from("/cf/zz-locked.txt", 1, &mut &b"x"[..]).is_err());
    assert!(fs.make_dir("/cf/zz-locked").is_err());
    fs.unlock(&m.part, &m.key_hex).unwrap();

    let body = |i: usize| -> Vec<u8> { format!("body {i}\n").repeat(1 + i % 700).into_bytes() };
    let names = [
        "Novo.TXT",
        "Café-ÓTIMO.txt",
        "Ωmega-ΣΑΣ.dat",
        "Ǆ-digraph.txt",
        "日本-新しい.txt",
        "Zürich Straße 12.txt",
    ];
    for dir in ["/cf", "/cf/Sub", "/cf/Many", "/cf/Big"] {
        for (i, n) in names.iter().enumerate() {
            put(&mut fs, &format!("{dir}/{n}"), &body(i));
        }
        fs.make_dir(&format!("{dir}/Pasta Nova")).unwrap();
        put(&mut fs, &format!("{dir}/Pasta Nova/Dentro.TXT"), b"inside\n");
    }
    for i in 0..400 {
        let n = if i % 2 == 0 { "NOVO-" } else { "novo-" };
        put(&mut fs, &format!("/cf/{n}{i:04}.bin"), &body(i));
        put(&mut fs, &format!("/cf/Many/{n}{i:04}.bin"), b"m");
    }
    // a name that folds to an existing one is refused
    assert!(fs.make_dir("/cf/NOVO.txt").is_err());
    assert!(fs.rename("/cf/Sub/Novo.TXT", "/cf/NOVO.txt").is_err());
    // a name can move (to a folder with a key of its own) and go; another
    // spelling reaches it
    fs.rename("/cf/Novo.TXT", "/cf/Sub/Movido.txt").unwrap();
    fs.rename("/cf/SUB/MOVIDO.TXT", "/cf/Pasta Nova/Movido.txt").unwrap();
    fs.delete("/cf/novo-0001.bin", false).unwrap();
    fs.delete("/cf/Many/FILE-0003.txt", false).unwrap();
    fs.delete("/cf/Many/NOVO-0100.bin", false).unwrap();
    fs.delete("/cf/Pasta Nova", true).unwrap();
    drop(fs);

    crate::verdict::assert_clean("f2fs", &p, "encrypted casefolded writes");

    let mut fs = open_f2fs(&p, false);
    for k in fs.list("/cf").unwrap() {
        assert!(k.name.starts_with("<encrypted name "), "{}", k.name);
    }
    fs.unlock(&m.part, &m.key_hex).unwrap();
    let checked = assert_f2fs_hashes(&fs, &["/cf", "/cf/Sub", "/cf/Many", "/cf/Big", "/cf/Sub/DEEP"]);
    assert!(checked > 4000, "compared {checked}");
    assert!(fs.lookup("/cf/Novo.TXT").is_err());
    assert!(fs.lookup("/cf/Pasta Nova").is_err(), "the folder was removed");
    for (i, n) in names.iter().enumerate() {
        for dir in ["/cf", "/cf/Sub", "/cf/Many", "/cf/Big"] {
            if dir == "/cf" && i == 0 {
                continue;
            }
            assert_eq!(
                fs.read_file_all(&format!("{dir}/{n}"), 1 << 20).unwrap(),
                body(i),
                "{dir}/{n}"
            );
        }
    }
    assert_eq!(
        fs.read_file_all("/cf/ZÜRICH STRASSE 12.TXT", 1 << 20).unwrap(),
        body(5)
    );
    assert_eq!(fs.read_file_all("/cf/many/NOVO-0002.BIN", 100).unwrap(), b"m");
    for (path, kind, size, sha) in &m.items {
        let Ok(path) = std::str::from_utf8(path) else {
            continue;
        };
        if *kind != 'f' || path.ends_with("File-0003.TXT") {
            continue;
        }
        if *size > 0 {
            assert_eq!(
                sha256(&fs.read_file_all(path, 1 << 30).unwrap()),
                *sha,
                "{path}"
            );
        }
    }
    let _ = std::fs::remove_file(&p);
}
