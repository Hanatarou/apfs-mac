//! Unpacks the stored fixture tarballs once, before any test runs.
//!
//! Every filesystem family keeps its test images in `fixtures/<fs>/*.tar.xz`
//! (made once by the `gen` script next to them, never at test time). This
//! extracts them next to each other into `fixtures/`, the place the tests read
//! from. A stamp file per tarball (size and modification time) makes later
//! runs skip the work; tests whose image is not in the base skip themselves.

use std::path::Path;
use std::process::Command;
use std::time::UNIX_EPOCH;

#[ctor::ctor(unsafe)]
fn extract_fixture_base() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let Ok(families) = std::fs::read_dir(&root) else {
        return;
    };
    for family in families.flatten() {
        let dir = family.path();
        let Ok(files) = std::fs::read_dir(&dir) else {
            continue;
        };
        for file in files.flatten() {
            let tarball = file.path();
            let name = file.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".tar.xz") {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&tarball) else {
                continue;
            };
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            let want = format!("{} {}", meta.len(), mtime);
            let stamp = root.join(format!(
                ".stamp-{}-{}",
                family.file_name().to_string_lossy(),
                name
            ));
            if std::fs::read_to_string(&stamp).is_ok_and(|s| s == want) {
                continue;
            }
            let ok = Command::new("tar")
                .arg("-xJf")
                .arg(&tarball)
                .arg("-C")
                .arg(&root)
                .status()
                .is_ok_and(|s| s.success());
            if ok {
                let _ = std::fs::write(&stamp, want);
            } else {
                eprintln!("fixtures: could not extract {}", tarball.display());
            }
        }
    }
}
