//! One entry point for "is this image consistent?".
//!
//! The judge is the userspace checker of the format (e2fsck, btrfs check,
//! xfs_repair, fsck.f2fs, zdb, apfsck).
//! A verdict is cached by SHA-256 of the image, the kind and the checker's
//! version line, so a golden image that was judged once is not judged again
//! (`target/verdicts/`). A missing checker skips the extra judge, or fails
//! when `RAWFS_REQUIRE_TOOLS=1` (CI and release).

use std::path::{Path, PathBuf};
use std::process::Command;

/// What a judge says about an image: `Ok` is clean.
pub type Verdict = Result<(), String>;

fn require_tools() -> bool {
    std::env::var_os("RAWFS_REQUIRE_TOOLS").is_some_and(|v| v != "0")
}

fn sha256(data: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn cache_dir() -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/verdicts");
    let _ = std::fs::create_dir_all(&d);
    d
}

/// The command (program, arguments before the image path) of the userspace
/// checker of `kind`, and the arguments that print its version.
fn tool(kind: &str) -> Option<(&'static str, &'static [&'static str], &'static [&'static str])> {
    Some(match kind {
        "ext4" => ("e2fsck", &["-f", "-n"], &["-V"]),
        "btrfs" => ("btrfs", &["check", "--check-data-csum"], &["--version"]),
        "xfs" => ("xfs_repair", &["-n", "-f"], &["-V"]),
        "f2fs" => ("fsck.f2fs", &["--dry-run"], &["-V"]),
        "apfs" => ("apfsck", &[], &["-v"]),
        _ => return None,
    })
}

fn version(prog: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(prog).args(args).output().ok()?;
    let mut t = String::from_utf8_lossy(&o.stdout).into_owned();
    t.push_str(&String::from_utf8_lossy(&o.stderr));
    Some(t.lines().next().unwrap_or("").trim().to_string())
}

/// The userspace checker on `path`. `None`: no checker for this kind, or it
/// is not installed (a failure instead when `RAWFS_REQUIRE_TOOLS=1`).
fn external(kind: &str, path: &Path, key: &str) -> Option<Verdict> {
    let (prog, args, vargs) = tool(kind)?;
    let Some(ver) = version(prog, vargs) else {
        assert!(
            !require_tools(),
            "{prog} is missing (RAWFS_REQUIRE_TOOLS is set)"
        );
        eprintln!("skipped: {prog} missing");
        return None;
    };
    let file = cache_dir().join(format!("{}-{kind}", sha256(format!("{key}|{ver}").as_bytes())));
    if let Ok(t) = std::fs::read_to_string(&file) {
        return Some(match t.strip_prefix("ok") {
            Some(_) => Ok(()),
            None => Err(t),
        });
    }
    let o = Command::new(prog).args(args).arg(path).output().ok()?;
    let ok = o.status.success();
    let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&o.stderr));
    let _ = std::fs::write(&file, if ok { "ok".to_string() } else { text.clone() });
    Some(if ok { Ok(()) } else { Err(text) })
}

/// Judges `path` as `kind`; `Err` carries what the judges said.
pub fn judge(kind: &str, path: &Path) -> Verdict {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let key = sha256(&bytes);
    drop(bytes);
    match external(kind, path, &key) {
        Some(Err(t)) => Err(format!("{kind} checker:\n{t}")),
        _ => Ok(()),
    }
}

/// Panics with the verdict when `path` is not consistent as `kind`.
pub fn assert_clean(kind: &str, path: &Path, when: &str) {
    if let Err(e) = judge(kind, path) {
        panic!("{when}: {e}");
    }
}

/// Runs `f` (a checker with its own pass rule) on the image at `path`, or
/// returns the verdict cached for the same image bytes, kind and `ver`.
pub fn cached(kind: &str, ver: &str, path: &Path, f: &dyn Fn() -> Verdict) -> Verdict {
    let Ok(bytes) = std::fs::read(path) else {
        return f();
    };
    let key = sha256(&bytes);
    drop(bytes);
    cached_key(kind, ver, &key, f)
}

/// Like `cached`, for a verdict about several files at once (the members of
/// a pool): `key` is any digest of all of their bytes.
pub fn cached_key(kind: &str, ver: &str, key: &str, f: &dyn Fn() -> Verdict) -> Verdict {
    let file = cache_dir().join(format!("{}-{kind}", sha256(format!("{key}|{ver}").as_bytes())));
    if let Ok(t) = std::fs::read_to_string(&file) {
        return match t.strip_prefix("ok") {
            Some(_) => Ok(()),
            None => Err(t),
        };
    }
    let v = f();
    let _ = std::fs::write(&file, match &v {
        Ok(()) => "ok".to_string(),
        Err(t) => t.clone(),
    });
    v
}

/// SHA-256 over the bytes of every file of `dir`, in name order.
pub fn dir_digest(dir: &Path) -> String {
    use sha2::Digest;
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|d| d.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    names.sort();
    let mut h = sha2::Sha256::new();
    for n in names {
        h.update(n.file_name().unwrap_or_default().as_encoded_bytes());
        if let Ok(b) = std::fs::read(&n) {
            h.update(&b);
        }
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}
