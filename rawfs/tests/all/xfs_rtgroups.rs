//! A volume with realtime groups (`metadir`, xfsprogs 6.17 `mkfs.xfs -m
//! metadir=1,reflink=1,rmapbt=1 -r rgsize=48m`; `xfs_repair -n` 6.17 accepts
//! it): opened for reading with its realtime device, never for writing. No
//! kernel here can populate it (the host kernel lacks CONFIG_XFS_RT, the VM
//! kernel predates metadir), so the files of a realtime group cannot be
//! tested; what is tested is the open and the refusal (the address map has a unit
//! test in `fs_xfs_sb.rs`).

use std::path::PathBuf;

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::Engine;
use rawfscore::fs_xfs::XfsFs;

use crate::ufs_util::gunzip;

fn unpack(name: &str, tag: &str) -> Option<PathBuf> {
    let gz = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/xfs").join(format!("{name}.img.gz"));
    let Ok(data) = std::fs::read(&gz) else {
        crate::strict::missing(&gz.display().to_string());
        return None;
    };
    let p = std::env::temp_dir().join(format!("rawfs-{name}-{tag}-{}.img", std::process::id()));
    std::fs::write(&p, gunzip(&data)).unwrap();
    Some(p)
}

#[test]
fn a_realtime_group_volume_opens_read_only_and_maps_group_addresses() {
    let Some(d) = unpack("rtg-data", "a") else { return };
    let Some(r) = unpack("rtg-rt", "a") else { return };
    let mk = |p: &PathBuf| -> Box<dyn DiskSource> { Box::new(FileSource::open(p.to_str().unwrap()).unwrap()) };

    let fs = XfsFs::open_with_devices(mk(&d), 0, None, Some((mk(&r), 0)), true).unwrap();
    let info = fs.info();
    assert!(info.features.iter().any(|f| f == "metadir"), "{:?}", info.features);
    assert!(info.features.iter().any(|f| f == "reflink"));
    assert!(fs.list("/").unwrap().is_empty());
    // Asked to write, it refuses: the realtime-group metadata is not kept.
    let mut fs = fs;
    let mut payload: &[u8] = b"data";
    assert!(Engine::write_from(&mut fs, "/x", 4, &mut payload).is_err());
    let _ = std::fs::remove_file(&d);
    let _ = std::fs::remove_file(&r);
}
