//! UFS inside a BSD disklabel: on a whole disk (no MBR) and in an MBR slice
//! (type 0xA5), on images FreeBSD made with gpart and newfs. The partition
//! scan lists every labelled partition, the application opens any of them,
//! the engine reads every file against the manifest FreeBSD wrote, writes,
//! and the independent checker accepts the partition afterwards.

use std::path::{Path, PathBuf};

use rawfscore::App;
use rawfscore::disk::FileSource;
use rawfscore::disk::gpt::{Partition, scan_partitions};
use rawfscore::fs_engine::Engine;

use crate::ufs_util::{check, fixture, sha256_hex};

struct Item {
    path: String,
    sha: String,
    size: usize,
}

fn manifest(name: &str) -> Option<Vec<Item>> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/ufs")
        .join(format!("{name}.manifest"));
    let text = std::fs::read_to_string(&p).ok()?;
    Some(
        text.lines()
            .filter(|l| !l.is_empty())
            .map(|l| {
                let f: Vec<&str> = l.split(' ').collect();
                Item {
                    path: f[0].trim_start_matches('.').to_string(),
                    sha: f[1].to_string(),
                    size: f[2].parse().unwrap(),
                }
            })
            .collect(),
    )
}

fn scan(path: &Path) -> Vec<Partition> {
    scan_partitions(&FileSource::open(path.to_str().unwrap()).unwrap())
}

fn compare(fs: &dyn Engine, name: &str, tag: &str) {
    let items = manifest(name).unwrap_or_else(|| panic!("manifest {name} missing"));
    assert!(items.len() >= 3);
    for it in &items {
        let data = fs
            .read_file_all(&it.path, 1 << 28)
            .unwrap_or_else(|e| panic!("{tag}: read {}: {e}", it.path));
        assert_eq!(data.len(), it.size, "{tag}: size of {}", it.path);
        assert_eq!(sha256_hex(&data), it.sha, "{tag}: content of {}", it.path);
    }
    assert!(fs.lookup("/link").unwrap().is_symlink, "{tag}: link");
}

fn open_at(img: &Path, base: u64, writable: bool) -> Box<dyn Engine> {
    let src = if writable {
        FileSource::open_rw(img.to_str().unwrap())
    } else {
        FileSource::open(img.to_str().unwrap())
    }
    .unwrap();
    rawfscore::fs_ufs::open(Box::new(src), base, writable).expect("open ufs")
}

/// The partition checked as if it were a volume of its own.
fn check_part(img: &Path, p: &Partition, when: &str) {
    let all = std::fs::read(img).unwrap();
    let part = &all[p.start_offset as usize..(p.start_offset + p.size_bytes) as usize];
    let rep = check(part);
    assert!(rep.clean(), "{when}: {rep:#?}");
}

fn ufs_parts(img: &Path) -> Vec<Partition> {
    scan(img)
        .into_iter()
        .filter(|p| p.fs_guess.as_deref() == Some("ufs"))
        .collect()
}

fn walk(fixture_name: &str, manifests: &[&str]) {
    let Some(img) = fixture(fixture_name) else {
        return;
    };
    let parts = ufs_parts(img.path());
    assert_eq!(parts.len(), manifests.len(), "{fixture_name}: {parts:#?}");
    // Reading through the engine at each partition.
    for (p, m) in parts.iter().zip(manifests) {
        let fs = open_at(img.path(), p.start_offset, false);
        compare(fs.as_ref(), m, &format!("{fixture_name} {}", p.type_name));
    }
    // The application: pick each partition by its number.
    for (p, m) in parts.iter().zip(manifests) {
        let mut app = App::default();
        app.source_path = img.path().to_string_lossy().into_owned();
        app.partition = p.index;
        app.open_source();
        let t = app.target.as_ref().unwrap_or_else(|| {
            panic!(
                "{fixture_name}: partition {} not opened: {}",
                p.index, app.status
            )
        });
        compare_dyn(t.as_fs(), m);
        assert_eq!(app.opened.as_ref().unwrap().kind, "ufs");
    }
    // Writing on each partition leaves the other alone and the volume clean.
    for (k, p) in parts.iter().enumerate() {
        let other = &parts[1 - k % 2];
        let before: Vec<u8> = {
            let all = std::fs::read(img.path()).unwrap();
            all[other.start_offset as usize..(other.start_offset + other.size_bytes) as usize]
                .to_vec()
        };
        {
            let mut app = App::default();
            app.source_path = img.path().to_string_lossy().into_owned();
            app.partition = p.index;
            app.write_mode = true;
            app.open_source();
            assert!(
                app.target.as_ref().is_some_and(|t| t.writable()),
                "{fixture_name}: partition {} not writable: {}",
                p.index,
                app.status
            );
            match app.target.as_mut().unwrap() {
                rawfscore::app::Target::Other(fs) => {
                    let body = vec![0x5Au8; 123_457];
                    fs.write_from("/written.bin", body.len() as u64, &mut &body[..])
                        .unwrap();
                    fs.make_dir("/newdir").unwrap();
                    fs.rename("/tag.txt", "/newdir/tag.txt").unwrap();
                }
                _ => panic!("UFS is an engine volume"),
            }
        }
        check_part(
            img.path(),
            p,
            &format!("{fixture_name}: after writing {}", p.index),
        );
        let after = std::fs::read(img.path()).unwrap();
        assert_eq!(
            &after[other.start_offset as usize..(other.start_offset + other.size_bytes) as usize],
            &before[..],
            "{fixture_name}: the other partition changed"
        );
        let fs = open_at(img.path(), p.start_offset, false);
        assert_eq!(
            fs.read_file_all("/written.bin", 1 << 24).unwrap().len(),
            123_457
        );
        assert!(fs.lookup("/newdir/tag.txt").is_ok());
    }
}

fn compare_dyn(fs: &dyn rawfscore::fs_core::FileSystem, m: &str) {
    for it in manifest(m).unwrap() {
        let data = fs.read_file_all(&it.path, 1 << 28).unwrap();
        assert_eq!(sha256_hex(&data), it.sha, "{m}: {}", it.path);
    }
}

#[test]
fn ufs_in_a_bsd_label_on_a_whole_disk() {
    walk(
        "ufs-bsdlabel-whole",
        &["ufs-bsdlabel-whole.a", "ufs-bsdlabel-whole.d"],
    );
}

#[test]
fn ufs_in_a_bsd_label_in_an_mbr_slice() {
    walk(
        "ufs-mbr-bsdlabel",
        &["ufs-mbr-bsdlabel.a", "ufs-mbr-bsdlabel.d"],
    );
}

/// What the scan shows for the whole-disk label, partition by partition.
#[test]
fn bsd_label_partitions_are_described() {
    let Some(img) = fixture("ufs-bsdlabel-whole") else {
        return;
    };
    let all = scan(img.path());
    let kinds: Vec<(&str, String)> = all.iter().map(|p| (p.kind, p.type_name.clone())).collect();
    assert!(kinds.iter().all(|(k, _)| *k == "BSD"), "{kinds:?}");
    assert!(kinds.iter().any(|(_, n)| n.contains("swap")), "{kinds:?}");
    assert_eq!(kinds.iter().filter(|(_, n)| n.contains("UFS")).count(), 2);
    // never the whole-disk 'c'
    assert!(all.iter().all(|p| !p.type_name.contains("(c)")), "{all:#?}");
    let _: Option<PathBuf> = None;
}
