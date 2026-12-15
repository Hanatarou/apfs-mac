//! Shared helpers of the APFS tests: fixtures, scratch images, the checker.

use std::path::{Path, PathBuf};
use std::process::Command;

use rawfscore::disk::FileSource;
use rawfscore::fs_apfs::ApfsFs;

/// A fixture under fixtures/, or None (with a note) when it is missing.
pub fn fixture(name: &str) -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    if !p.exists() {
        fetch_mac(name, &p);
    }
    if p.exists() {
        Some(p)
    } else {
        eprintln!("skipped: fixtures/{name} missing (tools/make_test_images_apfs.sh)");
        crate::strict::missing(name);
        None
    }
}

/// The macOS images come from the dissect.apfs project (AGPL-3.0). The
/// source zip carries the upstream `<name>.bin.gz` files byte for byte (see
/// fixtures/apfs-mac/NOTICE); the `.bin` the tests read is made here, once,
/// by decompressing that file. A `.bin.gz` that is missing is downloaded
/// from the upstream repository first.
fn fetch_mac(name: &str, dest: &Path) {
    let Some(stem) = name.strip_prefix("apfs-mac/").and_then(|n| n.strip_suffix(".bin")) else {
        return;
    };
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if dest.exists() {
        return;
    }
    let dir = dest.parent().unwrap();
    let _ = std::fs::create_dir_all(dir);
    let gz = dir.join(format!("{stem}.bin.gz"));
    if !gz.exists() {
        let tmp = gz.with_extension("gz.tmp");
        let cmd = format!(
            "curl -sSfL -o '{}' https://media.githubusercontent.com/media/fox-it/dissect.apfs/main/tests/_data/{stem}.bin.gz",
            tmp.display()
        );
        let ok = Command::new("sh").args(["-c", &cmd]).status().is_ok_and(|s| s.success());
        if ok {
            let _ = std::fs::rename(&tmp, &gz);
        } else {
            let _ = std::fs::remove_file(&tmp);
            return;
        }
    }
    let tmp = dest.with_extension("tmp");
    let cmd = format!("gunzip -c '{}' > '{}'", gz.display(), tmp.display());
    let ok = Command::new("sh").args(["-c", &cmd]).status().is_ok_and(|s| s.success());
    if ok && std::fs::metadata(&tmp).is_ok_and(|m| m.len() > 0) {
        let _ = std::fs::rename(&tmp, dest);
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

pub fn sha256(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

pub fn open_ro(path: &Path) -> ApfsFs {
    let src = FileSource::open(path.to_str().unwrap()).expect("open image");
    ApfsFs::open(Box::new(src), 0, false).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn open_rw(path: &Path) -> ApfsFs {
    let src = FileSource::open_rw(path.to_str().unwrap()).expect("open image rw");
    ApfsFs::open(Box::new(src), 0, true).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn tool(name: &str) -> Option<String> {
    // RAWFS_APFS_TOOL_DIR: a folder of apfsprogs built from source (one
    // sub-folder per tool); it comes before the installed ones.
    if let Ok(dir) = std::env::var("RAWFS_APFS_TOOL_DIR") {
        let local = format!("{dir}/{name}/{name}");
        if Path::new(&local).exists() {
            eprintln!("using {local}");
            return Some(local);
        }
    }
    Command::new("which")
        .arg(name)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// The checker to run: the newest apfsck built from source, else the
/// packaged one (older packaged versions reject what the newest mkapfs
/// writes, "bad first entry in ephemeral info", so they cannot judge).
pub fn checkers() -> Vec<String> {
    tool("apfsck").into_iter().collect()
}

/// Runs `apfsck -w` (every checker): it must exit 0 and print nothing.
pub fn fsck(path: &Path, when: &str) {
    for ck in checkers() {
        let v = crate::verdict::cached("apfs", &ck, path, &|| {
            let o = Command::new(&ck)
                .arg("-w")
                .arg(path)
                .output()
                .expect("apfsck");
            let out = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            if o.status.success() && out.trim().is_empty() {
                Ok(())
            } else {
                Err(out)
            }
        });
        if let Err(out) = v {
            panic!("{ck} -w {when}:\n{out}");
        }
    }
}

/// A fresh container made by mkapfs in a scratch file.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(name: &str, mib: u64, opts: &[&str]) -> Option<Scratch> {
        let Some(mk) = tool("mkapfs") else {
            eprintln!("skipped: mkapfs missing");
            return None;
        };
        if checkers().is_empty() {
            eprintln!("skipped: apfsck missing");
            return None;
        }
        let dir = std::env::temp_dir().join("rawfs-apfs-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(format!("{name}-{}.img", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let f = std::fs::File::create(&p).unwrap();
        f.set_len(mib << 20).unwrap();
        drop(f);
        let ok = Command::new(mk)
            .args(opts)
            .arg(&p)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        assert!(ok, "mkapfs failed");
        Some(Scratch(p))
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
