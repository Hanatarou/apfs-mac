//! Shared helpers of the fscrypt tests: fixtures made by
//! `tools/make_crypt_fixtures_linux.sh` (the Linux kernel's own fscrypt in
//! the VM) and their manifests.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rawfscore::fs_core::{FileSystem, FsError};
use sha2::Digest;

pub fn fixture(name: &str) -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/crypt")
        .join(name);
    if p.exists() {
        Some(p)
    } else {
        eprintln!(
            "skipping: {} missing (run tools/make_crypt_fixtures_linux.sh)",
            p.display()
        );
        crate::strict::missing(name);
        None
    }
}

pub fn sha256(d: &[u8]) -> String {
    sha2::Sha256::digest(d)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// One entry of a manifest.
#[derive(Debug, Clone)]
pub struct Item {
    pub kind: char,
    pub size: u64,
    pub sha: String,
    pub extra: String,
}

/// One encrypted folder: its key and what is inside.
pub struct Folder {
    pub path: String,
    pub part: String,
    pub key_hex: String,
    pub items: BTreeMap<String, Item>,
}

pub struct Manifest {
    pub folders: Vec<Folder>,
    pub plain: Vec<(String, Item)>,
}

pub fn manifest(name: &str) -> Option<Manifest> {
    let text = std::fs::read_to_string(fixture(name)?).ok()?;
    let mut m = Manifest {
        folders: vec![],
        plain: vec![],
    };
    for l in text.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f[0] == "#key" {
            m.folders.push(Folder {
                path: f[1].to_string(),
                part: format!("fscrypt:{}", f[2]),
                key_hex: f[3].to_string(),
                items: BTreeMap::new(),
            });
            continue;
        }
        let it = Item {
            kind: f[1].chars().next().unwrap(),
            size: f[2].parse().unwrap(),
            sha: f[3].to_string(),
            extra: f.get(4).unwrap_or(&"").to_string(),
        };
        match m
            .folders
            .iter_mut()
            .rev()
            .find(|d| f[0].starts_with(&format!("{}/", d.path)) || f[0] == d.path)
        {
            Some(d) => {
                d.items.insert(f[0].to_string(), it);
            }
            None => m.plain.push((f[0].to_string(), it)),
        }
    }
    Some(m)
}

/// Compares every item of the folder with what the engine shows.
/// `link` reads symlink targets (not part of `FileSystem`).
pub fn check_folder(
    fs: &dyn FileSystem,
    d: &Folder,
    link: &dyn Fn(&str) -> Option<String>,
) -> usize {
    let mut n = 0;
    // Listing: each folder's names equal the manifest's children.
    let mut kids: BTreeMap<String, Vec<String>> = BTreeMap::new();
    kids.entry(d.path.clone()).or_default();
    for p in d.items.keys() {
        let (par, name) = p.rsplit_once('/').unwrap();
        kids.entry(par.to_string())
            .or_default()
            .push(name.to_string());
    }
    for (par, want) in &mut kids {
        want.sort();
        let mut got: Vec<String> = fs
            .list(par)
            .unwrap_or_else(|e| panic!("list {par}: {e}"))
            .into_iter()
            .map(|e| e.name)
            .collect();
        got.sort();
        assert_eq!(&got, want, "names of {par}");
    }
    for (p, it) in &d.items {
        let e = fs.lookup(p).unwrap_or_else(|e| panic!("lookup {p}: {e}"));
        match it.kind {
            'd' => assert!(e.is_dir, "{p} must be a folder"),
            'l' => {
                assert!(e.is_symlink, "{p} must be a link");
                if let Some(t) = link(p) {
                    assert_eq!(t, it.extra, "target of {p}");
                }
            }
            _ => {
                assert!(!e.is_dir && !e.is_symlink, "{p} must be a file");
                assert_eq!(e.size, it.size, "size of {p}");
                let data = fs
                    .read_file_all(p, 1 << 30)
                    .unwrap_or_else(|e| panic!("read {p}: {e}"));
                assert_eq!(data.len() as u64, it.size, "length of {p}");
                assert_eq!(sha256(&data), it.sha, "content of {p}");
                // A read in the middle, across block boundaries.
                if it.size > 6000 {
                    let mut buf = vec![0u8; 5000];
                    let got = fs.read_file(p, 3000, &mut buf).unwrap();
                    assert_eq!(&buf[..got], &data[3000..3000 + got], "ranged read of {p}");
                }
            }
        }
        n += 1;
    }
    n
}

/// The whole locked/unlock scenario of one image; `check` verifies an
/// unlocked folder and returns how many entries it compared.
pub fn run_locked_and_unlock<F: FileSystem + ?Sized>(
    fs: &mut F,
    m: &Manifest,
    check: impl Fn(&F, &Folder) -> usize,
) {
    assert!(!m.folders.is_empty());
    let locked = fs.locked();
    assert_eq!(
        locked.len(),
        m.folders.len(),
        "one locked part per key: {locked:?}"
    );
    for d in &m.folders {
        assert!(
            locked
                .iter()
                .any(|l| l.id == d.part && l.label.starts_with(&d.path)),
            "{} in {locked:?}",
            d.part
        );
    }
    // Locked: names are placeholders and reads are refused.
    for d in &m.folders {
        let kids = fs.list(&d.path).unwrap();
        assert!(!kids.is_empty());
        for k in &kids {
            assert!(k.name.starts_with("<encrypted name "), "{}", k.name);
            let p = format!("{}/{}", d.path, k.name);
            assert_eq!(
                fs.lookup(&p).unwrap().inode,
                k.inode,
                "placeholders resolve"
            );
            if !k.is_dir && !k.is_symlink && k.size > 0 {
                let e = fs.read_file_all(&p, 1 << 30).unwrap_err();
                assert!(is_unsupported(&e), "locked read: {e}");
            }
        }
    }
    // A wrong key (and garbage) is refused and changes nothing.
    for d in &m.folders {
        for bad in [
            "00".repeat(64),
            "zz".into(),
            "12".into(),
            "".into(),
            "ab".repeat(100),
        ] {
            match fs.unlock(&d.part, &bad) {
                Err(FsError::WriteRefused(_)) => {}
                other => panic!("wrong key must be WriteRefused: {other:?}"),
            }
        }
        assert!(fs.locked().iter().any(|l| l.id == d.part), "still locked");
    }
    assert_eq!(fs.locked().len(), m.folders.len());
    let first = &m.folders[0];
    assert!(
        fs.read_file_all(&format!("{}/small.txt", first.path), 1 << 20)
            .is_err()
    );
    // Unlock each folder with its key; the others stay locked.
    let mut total = 0;
    for (i, d) in m.folders.iter().enumerate() {
        fs.unlock(&d.part, &d.key_hex)
            .unwrap_or_else(|e| panic!("unlock {}: {e}", d.part));
        assert_eq!(fs.locked().len(), m.folders.len() - i - 1);
        total += check(fs, d);
    }
    assert!(total > 400, "checked {total} entries");
    // The plain file next to them is untouched.
    for (p, it) in &m.plain {
        assert_eq!(sha256(&fs.read_file_all(p, 1 << 20).unwrap()), it.sha);
    }
}

pub fn is_unsupported(e: &FsError) -> bool {
    matches!(e, FsError::Unsupported(_))
}
