//! Subvolumes: creating an empty one, writing in it, reading it back, and
//! deleting subvolumes (including ones made by mkfs.btrfs --subvol) with
//! everything in them. Judged by `btrfs check --check-data-csum`.

use std::path::{Path, PathBuf};
use std::process::Command;

use rawfscore::disk::FileSource;
use rawfscore::fs_btrfs::{BtrfsFs, OpenOptions};
use rawfscore::fs_core::FileSystem;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
}

fn open(img: &Path) -> BtrfsFs {
    let s = FileSource::open_rw(img.to_str().unwrap()).expect("open image");
    BtrfsFs::open_with_opts(Box::new(s), 0, &OpenOptions { writable: true }).expect("open btrfs")
}

fn check(img: &Path, when: &str) {
    let o = Command::new("btrfs")
        .args(["check", "--check-data-csum"])
        .arg(img)
        .output()
        .expect("btrfs check");
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert!(o.status.success(), "{when}: btrfs check:\n{text}");
}

fn data(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

/// A volume made by mkfs.btrfs with one file.
fn image(name: &str) -> Option<PathBuf> {
    if !have("mkfs.btrfs") || !have("btrfs") {
        eprintln!("skipping: btrfs-progs missing");
        crate::strict::missing("btrfs-progs");
        return None;
    }
    let dir = std::env::temp_dir().join(format!("rawfs-sv-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("top.txt"), b"top").unwrap();
    let img = dir.with_extension("img");
    let f = std::fs::File::create(&img).unwrap();
    f.set_len(256 << 20).unwrap();
    drop(f);
    let o = Command::new("mkfs.btrfs")
        .args(["-q", "-f", "--rootdir"])
        .arg(&dir)
        .arg(&img)
        .output()
        .expect("mkfs.btrfs");
    assert!(o.status.success(), "mkfs.btrfs: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let _ = std::fs::remove_dir_all(&dir);
    Some(img)
}

#[test]
fn a_new_subvolume_takes_files_and_survives_check() {
    let Some(img) = image("create") else { return };
    check(&img, "fixture");
    {
        let mut fs = open(&img);
        fs.make_dir("/dir").unwrap();
        fs.make_subvolume("/sv1").unwrap();
        fs.make_subvolume("/dir/sv2").unwrap();
        assert!(fs.make_subvolume("/sv1").is_err(), "name taken");
        assert!(fs.make_subvolume("/nope/sv3").is_err(), "parent missing");
    }
    check(&img, "after creating two subvolumes");
    {
        let mut fs = open(&img);
        fs.write_file("/sv1/a.bin", &data(200_000, 1)).unwrap();
        fs.make_dir("/sv1/sub").unwrap();
        fs.write_file("/sv1/sub/b.txt", b"hello").unwrap();
        fs.write_file("/dir/sv2/c.bin", &data(5_000, 2)).unwrap();
        fs.make_subvolume("/sv1/inner").unwrap();
        fs.write_file("/sv1/inner/x", b"x").unwrap();
    }
    check(&img, "after writing in the subvolumes");
    let fs = open(&img);
    assert_eq!(fs.read_file_all("/sv1/a.bin", 1 << 20).unwrap(), data(200_000, 1));
    assert_eq!(fs.read_file_all("/sv1/sub/b.txt", 64).unwrap(), b"hello");
    assert_eq!(fs.read_file_all("/dir/sv2/c.bin", 1 << 20).unwrap(), data(5_000, 2));
    assert_eq!(fs.read_file_all("/sv1/inner/x", 8).unwrap(), b"x");
    if let Some(keep) = std::env::var_os("RAWFS_KEEP_IMG") {
        let _ = std::fs::copy(&img, keep);
    }
    let _ = std::fs::remove_file(&img);
}

#[test]
fn subvolumes_are_deleted_with_everything_in_them() {
    let Some(img) = image("delete") else { return };
    check(&img, "fixture");
    {
        let mut fs = open(&img);
        for sv in ["/one", "/two"] {
            fs.make_subvolume(sv).unwrap();
            fs.make_dir(&format!("{sv}/d")).unwrap();
            fs.write_file(&format!("{sv}/inside.bin"), &data(300_000, 7)).unwrap();
            fs.write_file(&format!("{sv}/d/small.txt"), b"small").unwrap();
        }
    }
    check(&img, "two subvolumes made");
    {
        let mut fs = open(&img);
        assert!(fs.delete("/one", false).is_err(), "needs recursive");
        fs.write_file("/one/more.bin", &data(900_000, 3)).unwrap();
        fs.delete("/one", true).unwrap();
        assert!(fs.lookup("/one").is_err());
        assert!(fs.lookup("/two/inside.bin").is_ok());
    }
    check(&img, "after deleting one subvolume");
    {
        let mut fs = open(&img);
        fs.make_subvolume("/three").unwrap();
        fs.write_file("/three/t", b"t").unwrap();
        fs.make_subvolume("/three/nested").unwrap();
        assert!(fs.delete("/three", true).is_err(), "holds a subvolume");
        fs.delete("/three/nested", true).unwrap();
        fs.delete("/two", true).unwrap();
        fs.delete("/three", true).unwrap();
    }
    check(&img, "after deleting all");
    let fs = open(&img);
    assert_eq!(fs.read_file_all("/top.txt", 8).unwrap(), b"top");
    let _ = std::fs::remove_file(&img);
}

/// A volume whose metadata uuid differs from its fsid (btrfstune -m): the
/// tree blocks carry the metadata uuid, and the writer keeps it so.
#[test]
fn a_volume_with_a_metadata_uuid_is_written() {
    if !have("btrfstune") {
        eprintln!("skipping: btrfstune missing");
        crate::strict::missing("btrfstune");
        return;
    }
    let Some(img) = image("metauuid") else { return };
    let o = Command::new("btrfstune").arg("-m").arg(&img).output().expect("btrfstune");
    assert!(o.status.success(), "btrfstune -m: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    check(&img, "after btrfstune -m");
    {
        let mut fs = open(&img);
        fs.make_dir("/d").unwrap();
        fs.write_file("/d/f.bin", &data(120_000, 9)).unwrap();
        fs.make_subvolume("/sv").unwrap();
        fs.write_file("/sv/g", b"g").unwrap();
        fs.delete("/d", true).unwrap();
    }
    check(&img, "after writes on a metadata_uuid volume");
    let fs = open(&img);
    assert_eq!(fs.read_file_all("/sv/g", 8).unwrap(), b"g");
    let _ = std::fs::remove_file(&img);
}

/// The UUID tree lists every subvolume by uuid: a new one is entered, a
/// deleted one is taken out again (the kernel would otherwise find the stale
/// entry only at the next mount).
#[test]
fn the_uuid_tree_follows_subvolumes() {
    if !have("btrfs") {
        crate::strict::missing("btrfs-progs");
        return;
    }
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/btrfs.img");
    if !src.exists() {
        crate::strict::missing("btrfs.img");
        return;
    }
    let img = std::env::temp_dir().join(format!("rawfs-uuidtree-{}.img", std::process::id()));
    std::fs::copy(&src, &img).unwrap();
    let entries = |when: &str| -> usize {
        let o = Command::new("btrfs")
            .args(["inspect-internal", "dump-tree", "-t", "9"])
            .arg(&img)
            .output()
            .expect("dump-tree");
        let t = String::from_utf8_lossy(&o.stdout).to_string();
        let n = t.matches("UUID_KEY_SUBVOL").count();
        eprintln!("{when}: {n} uuid entries");
        n
    };
    let base = entries("fixture");
    assert!(base >= 1, "the fixture has a UUID tree");
    {
        let mut fs = open(&img);
        fs.make_subvolume("/zz-sv1").unwrap();
        fs.make_subvolume("/zz-sv2").unwrap();
    }
    assert_eq!(entries("two made"), base + 2);
    check(&img, "uuid tree after create");
    {
        let mut fs = open(&img);
        fs.delete("/zz-sv1", true).unwrap();
    }
    assert_eq!(entries("one deleted"), base + 1);
    {
        let mut fs = open(&img);
        fs.delete("/zz-sv2", true).unwrap();
    }
    assert_eq!(entries("both deleted"), base);
    check(&img, "uuid tree after delete");
    let _ = std::fs::remove_file(&img);
}
