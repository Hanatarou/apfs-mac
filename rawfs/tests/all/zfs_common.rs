//! Shared helpers of the ZFS tests: fixtures made by
//! `tools/make_test_images_zfs.sh` (OpenZFS in the Linux VM and FreeBSD),
//! their manifests, scratch copies and the `zdb` judge.

use std::path::{Path, PathBuf};
use std::process::Command;

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_zfs::ZfsFs;
use sha2::Digest;

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

/// The fixture images `names` (all members of a pool), or None (with a
/// message) when they were not built.
pub fn fixture(names: &[&str]) -> Option<Vec<PathBuf>> {
    let v: Vec<PathBuf> = names.iter().map(|n| fixtures().join(n)).collect();
    if let Some(m) = v.iter().find(|p| !p.exists()) {
        eprintln!(
            "skipping: {} missing (run tools/make_test_images_zfs.sh)",
            m.display()
        );
        crate::strict::missing(&m.display().to_string());
        return None;
    }
    Some(v)
}

pub fn open_ro(paths: &[PathBuf]) -> ZfsFs {
    let srcs: Vec<(Box<dyn DiskSource>, u64)> = paths
        .iter()
        .map(|p| {
            (
                Box::new(FileSource::open(p.to_str().unwrap()).unwrap()) as Box<dyn DiskSource>,
                0,
            )
        })
        .collect();
    ZfsFs::open_members(srcs, false).unwrap_or_else(|e| panic!("open {paths:?}: {e}"))
}

pub fn open_rw(paths: &[PathBuf]) -> ZfsFs {
    let srcs: Vec<(Box<dyn DiskSource>, u64)> = paths
        .iter()
        .map(|p| {
            (
                Box::new(FileSource::open_rw(p.to_str().unwrap()).unwrap()) as Box<dyn DiskSource>,
                0,
            )
        })
        .collect();
    ZfsFs::open_members(srcs, true).unwrap_or_else(|e| panic!("open rw {paths:?}: {e}"))
}

/// A scratch copy of a fixture pool (all members) in its own folder, so
/// `zdb -e -p DIR` sees only this pool. Removed on drop.
pub struct Scratch {
    pub dir: PathBuf,
    pub members: Vec<PathBuf>,
    pub pool: String,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if std::env::var_os("RAWFS_ZFS_KEEP").is_some() {
            return;
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Scratch {
    pub fn new(tag: &str, names: &[&str], pool: &str) -> Option<Scratch> {
        let src = fixture(names)?;
        let dir = std::env::temp_dir().join(format!("rawfs-zfs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut members = Vec::new();
        for s in &src {
            let d = dir.join(s.file_name().unwrap());
            copy_sparse(s, &d);
            members.push(d);
        }
        Some(Scratch {
            dir,
            members,
            pool: pool.to_string(),
        })
    }

    pub fn open_rw(&self) -> ZfsFs {
        open_rw(&self.members)
    }

    /// As `open_rw`, for a pool that was not exported (`import -f`).
    pub fn open_rw_forced(&self) -> ZfsFs {
        let srcs: Vec<(Box<dyn DiskSource>, u64)> = self
            .members
            .iter()
            .map(|p| {
                (
                    Box::new(FileSource::open_rw(p.to_str().unwrap()).unwrap()) as Box<dyn DiskSource>,
                    0,
                )
            })
            .collect();
        ZfsFs::open_members_force(srcs, true, true).unwrap()
    }

    pub fn open_ro(&self) -> ZfsFs {
        open_ro(&self.members)
    }

    /// `zdb -e -p DIR -bcc POOL` (block leaks, double allocations and every
    /// checksum): None when zdb is not installed, else (ok, output).
    pub fn zdb(&self) -> Option<(bool, String)> {
        zdb_check(&self.dir, &self.pool)
    }

    /// Panics unless zdb accepts the pool (skips without zdb).
    pub fn judge(&self, when: &str) {
        if let Some((ok, out)) = self.zdb() {
            assert!(ok, "zdb rejects the pool {when}:\n{out}");
        }
    }
}

/// Copies an image keeping it sparse (holes stay holes).
pub fn copy_sparse(from: &Path, to: &Path) {
    let ok = Command::new("cp")
        .arg("--sparse=always")
        .arg(from)
        .arg(to)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        std::fs::copy(from, to).unwrap();
    }
}

/// `zdb -e -p DIR -bcc POOL`, judged once per content: a pool whose members
/// were judged before (same bytes, same zdb) is not walked again
/// (`verdict::cached_key`).
pub fn zdb_check(dir: &Path, pool: &str) -> Option<(bool, String)> {
    let size = std::fs::metadata("/usr/sbin/zdb").ok()?.len();
    let key = crate::verdict::dir_digest(dir);
    let ran = std::cell::Cell::new(None);
    let v = crate::verdict::cached_key("zfs", &format!("zdb-bcc-v6-{size}-{pool}"), &key, &|| {
        let r = zdb_run(dir, pool);
        let v = match &r {
            Some((true, _)) => Ok(()),
            Some((false, t)) => Err(t.clone()),
            None => Ok(()),
        };
        ran.set(Some(r));
        v
    });
    match (ran.take(), v) {
        (Some(r), _) => r,
        (None, Ok(())) => Some((true, String::new())),
        (None, Err(t)) => Some((false, t)),
    }
}

fn zdb_run(dir: &Path, pool: &str) -> Option<(bool, String)> {
    let o = Command::new("zdb")
        .args(["-e", "-p"])
        .arg(dir)
        .args(["-bcc", pool])
        .output()
        .ok()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let mut text = text;
    text.push_str(&zdb_space_report(dir, pool));
    let bad = [
        "leaked space",
        "double",
        "error",
        "mismatch",
        "corrupt",
        "FAILED",
        "assertion",
    ]
    .iter()
    .any(|w| text.contains(w));
    Some((o.status.success() && !bad, text))
}

/// Independent recount of each dataset's space. `zdb -P -dddddd` lists the
/// dataset's stored referenced bytes, its objset block pointer and, for
/// every object, the stored used bytes and every block pointer with the
/// allocated size of each of its copies. The recount, from the pointers
/// alone: the stored used bytes of each object must be the sum of its
/// pointers, and the dataset's referenced bytes the sum of all objects plus
/// the objset block. Returns a text with "space mismatch" lines for what
/// does not hold.
fn zdb_space_report(dir: &Path, pool: &str) -> String {
    // RAID-Z: the stored used bytes are the allocated bytes scaled by the
    // vdev's deflate ratio (parity left out), which zdb does not print, so
    // the exact recount holds only for single disks, mirrors and stripes.
    if let Ok(c) = Command::new("zdb").args(["-e", "-p"]).arg(dir).args(["-C", pool]).output()
        && String::from_utf8_lossy(&c.stdout).contains("'raidz'") {
            return "\nspace recount: skipped (raidz)\n".to_string();
        }
    let Ok(o) = Command::new("zdb")
        .args(["-e", "-p"])
        .arg(dir)
        .args(["-P", "-dddddd", pool])
        .output()
    else {
        return String::new();
    };
    let out = String::from_utf8_lossy(&o.stdout);
    // every `V:OFFSET:ASIZE` (hex) of a line, up to the checksum
    fn asizes(l: &str) -> u64 {
        let head = l.split("cksum=").next().unwrap_or(l);
        head.split([' ', '<', '>', '='])
            .filter_map(|t| {
                let f: Vec<&str> = t.split(':').collect();
                if f.len() == 3 && f.iter().all(|x| !x.is_empty() && x.chars().all(|c| c.is_ascii_hexdigit())) {
                    u64::from_str_radix(f[2], 16).ok()
                } else {
                    None
                }
            })
            .sum()
    }
    struct Set {
        name: String,
        stored: u64,
        root: u64,
        objs: Vec<(i64, u64, u64)>,
    }
    let mut sets: Vec<Set> = Vec::new();
    let mut in_obj = false;
    let mut in_ind = false;
    for l in out.lines() {
        if let Some(rest) = l.strip_prefix("Dataset ") {
            in_obj = false;
            in_ind = false;
            let Some((name, tail)) = rest.split_once(" [") else { continue };
            let Some((ty, tail)) = tail.split_once("], ID ") else { continue };
            if ty != "ZPL" {
                sets.push(Set { name: String::new(), stored: 0, root: 0, objs: Vec::new() });
                continue;
            }
            let f: Vec<&str> = tail.split(", ").collect();
            let stored = f.get(2).and_then(|x| x.parse().ok()).unwrap_or(0);
            let root = tail.split("rootbp").nth(1).map(asizes).unwrap_or(0);
            sets.push(Set { name: name.to_string(), stored, root, objs: Vec::new() });
            continue;
        }
        let Some(cur) = sets.last_mut() else { continue };
        if cur.name.is_empty() {
            continue;
        }
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 9 && f[0].parse::<i64>().is_ok() && f[1].parse::<u32>().is_ok() && f[4].parse::<u64>().is_ok() {
            cur.objs.push((f[0].parse().unwrap(), f[4].parse().unwrap(), 0));
            in_obj = true;
            in_ind = false;
        } else if let Some(sp) = l.strip_prefix("Spill block:") {
            if let Some(o) = cur.objs.last_mut() {
                o.2 += asizes(sp);
            }
        } else if l.trim() == "Indirect blocks:" {
            in_ind = in_obj;
        } else if in_ind && f.len() > 3 && f[1].starts_with('L') && f[0].chars().all(|c| c.is_ascii_hexdigit())
            && let Some(o) = cur.objs.last_mut() {
                o.2 += asizes(l);
            }
    }
    let mut rep = String::new();
    let mut n = 0;
    for s in sets.iter().filter(|s| !s.name.is_empty()) {
        n += 1;
        for (id, used, bps) in &s.objs {
            if used != bps {
                rep.push_str(&format!(
                    "space mismatch: {} object {id}: used {used} but its blocks add up to {bps}\n",
                    s.name
                ));
            }
        }
        let sum: u64 = s.objs.iter().map(|o| o.2).sum::<u64>() + s.root;
        if sum != s.stored {
            rep.push_str(&format!(
                "space mismatch: {} stores {} referenced bytes but its blocks add up to {sum}\n",
                s.name, s.stored
            ));
        }
    }
    format!("\nspace recount: {n} datasets\n{rep}")
}

pub fn sha(b: &[u8]) -> String {
    sha2::Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// One line of a manifest written by the guest after the kernel filled
/// the pool.
#[derive(Debug, Clone)]
pub struct Item {
    pub path: String,
    pub kind: char,
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    pub size: u64,
    pub nlink: u64,
    pub hash: String,
    pub xattrs: Vec<(String, String)>,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

pub fn manifest(name: &str) -> Option<Vec<Item>> {
    let p = fixtures().join(format!("{name}.manifest"));
    let Ok(text) = std::fs::read_to_string(&p) else {
        eprintln!("skipping: {} missing", p.display());
        return None;
    };
    Some(
        text.lines()
            .filter(|l| !l.is_empty())
            .map(|l| {
                let f: Vec<&str> = l.split('\t').collect();
                Item {
                    path: String::from_utf8(unhex(f[0])).unwrap(),
                    kind: f[1].chars().next().unwrap(),
                    mode: u32::from_str_radix(f[2], 8).unwrap(),
                    uid: f[3].parse().unwrap(),
                    gid: f[4].parse().unwrap(),
                    size: f[5].parse().unwrap(),
                    nlink: f[6].parse().unwrap(),
                    hash: f[7].to_string(),
                    xattrs: if f[8] == "-" {
                        Vec::new()
                    } else {
                        f[8].split(',')
                            .map(|x| {
                                let (n, h) = x.split_once('=').unwrap();
                                (n.to_string(), h.to_string())
                            })
                            .collect()
                    },
                }
            })
            .collect(),
    )
}

/// Reads a file the way the application does, in odd-sized steps.
pub fn read_stepped(fs: &dyn Engine, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 70_001];
    loop {
        let n = fs
            .read_file(path, out.len() as u64, &mut buf)
            .unwrap_or_else(|e| panic!("read {path}: {e}"));
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

/// Compares everything the engine shows below `at` with the manifest
/// `name`; `skip` lists path prefixes the engine is not expected to show
/// (an encrypted dataset, say). Returns the number of entries compared.
pub fn compare(fs: &ZfsFs, at: &str, name: &str, skip: &[&str]) -> usize {
    let Some(items) = manifest(name) else {
        return 0;
    };
    let base = at.trim_end_matches('/');
    let mut n = 0;
    for it in &items {
        if skip
            .iter()
            .any(|s| it.path == *s || it.path.starts_with(&format!("{s}/")))
        {
            continue;
        }
        let p = format!("{base}/{}", it.path);
        let (mode, uid, gid, nlink, size) = fs
            .stat(&p)
            .unwrap_or_else(|e| panic!("{name}: stat {p}: {e}"));
        assert_eq!(mode as u32 & 0o7777, it.mode, "{name}: mode of {p}");
        assert_eq!((uid, gid), (it.uid, it.gid), "{name}: owner of {p}");
        match it.kind {
            'f' => {
                assert_eq!(size, it.size, "{name}: size of {p}");
                assert_eq!(nlink, it.nlink, "{name}: links of {p}");
                let data = read_stepped(fs, &p);
                assert_eq!(sha(&data), it.hash, "{name}: content of {p}");
            }
            'l' => {
                let t = fs.read_link(&p).unwrap();
                assert_eq!(t.as_bytes(), unhex(&it.hash), "{name}: target of {p}");
            }
            'd' => {
                let mut got: Vec<String> = fs
                    .list(&p)
                    .unwrap_or_else(|e| panic!("{name}: list {p}: {e}"))
                    .into_iter()
                    .map(|e| e.name)
                    .filter(|n| n != ".zfs")
                    .collect();
                got.sort();
                let prefix = if it.path.is_empty() {
                    String::new()
                } else {
                    format!("{}/", it.path)
                };
                let mut want: Vec<String> = items
                    .iter()
                    .filter(|x| {
                        x.path.starts_with(&prefix)
                            && !x.path[prefix.len()..].contains('/')
                            // What the caller removed is not in the listing.
                            && !skip
                                .iter()
                                .any(|s| x.path == *s || x.path.starts_with(&format!("{s}/")))
                    })
                    .map(|x| x.path[prefix.len()..].to_string())
                    .collect();
                want.sort();
                got.retain(|g| want.contains(g) || !skip.iter().any(|_| false) && want.contains(g));
                assert_eq!(got, want, "{name}: entries of {p}");
            }
            _ => {}
        }
        let mut xa: Vec<(String, String)> = fs
            .attributes(&p)
            .unwrap_or_else(|e| panic!("{name}: xattrs of {p}: {e}"))
            .into_iter()
            .filter(|(n, _)| !n.starts_with("system."))
            .map(|(n, v)| (n, sha(&v)))
            .collect();
        xa.sort();
        assert_eq!(xa, it.xattrs, "{name}: xattrs of {p}");
        n += 1;
    }
    // The root folder itself.
    let _ = fs.list(if base.is_empty() { "/" } else { base }).unwrap();
    n
}

/// An image held in memory (read-only).
pub struct MemSource(pub Vec<u8>);

impl DiskSource for MemSource {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let o = offset.min(self.0.len() as u64) as usize;
        let n = buf.len().min(self.0.len() - o);
        buf[..n].copy_from_slice(&self.0[o..o + n]);
        Ok(n)
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.0.len() as u64)
    }
}


/// The ZFS writer stamps the fixed second below instead of the clock, so the
/// same writes give the same bytes and `zdb_check` can reuse its verdict.
#[ctor::ctor(unsafe)]
fn fixed_zfs_clock() {
    // SAFETY: runs before main, while the process is still single threaded.
    unsafe { std::env::set_var("RAWFS_FIXED_TIME", "1800000000") };
}
