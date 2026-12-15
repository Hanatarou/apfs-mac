//! F2FS reading: volumes made by mkfs.f2fs and filled by sload.f2fs (and,
//! when the fixtures exist, by the Linux kernel), compared byte for byte
//! with the source tree.

use crate::f2fs_util::*;

const FEATURE_SETS: &[&str] = &[
    "",
    "extra_attr,inode_checksum,sb_checksum,inode_crtime,lost_found",
    "extra_attr,project_quota,inode_checksum,inode_crtime,compression",
];
// flexible_inline_xattr is left out: sload.f2fs 1.16 writes inodes with
// inline_xattr_size 0 on such volumes, and fsck.f2fs "repairs" them by
// cutting 50 block addresses out of every file. Kernel-made fixtures and
// the writer tests cover that feature instead.

#[test]
fn f2fs_reads_sload_volumes() {
    let src = temp_dir("read-src");
    make_host_tree(&src);
    let want = host_tree(&src);
    for (i, features) in FEATURE_SETS.iter().enumerate() {
        let mut args = Vec::new();
        if !features.is_empty() {
            args.extend(["-O", features]);
        }
        let Some(img) = Image::new(&format!("read{i}"), 128, &args) else {
            return;
        };
        assert!(img.sload(&src, &[]), "sload");
        img.assert_clean("sload");
        let fs = img.open_ro();
        let got = engine_tree(&*fs);
        assert_same(&want, &got, &format!("features '{features}'"));
        let info = fs.info();
        assert_eq!(info.kind, "f2fs");
        assert!(info.unknown_features.is_empty());
        // Partial reads at odd offsets.
        let mut buf = vec![0u8; 10_000];
        let n = fs.read_file("/big", 5_000_000, &mut buf).expect("read");
        assert_eq!(n, 10_000);
        assert_eq!(&buf[..], &want["/big"].1[5_000_000..5_010_000]);
        assert!(fs.lookup("/many/n-0").is_ok());
        assert!(fs.lookup("/many/none").is_err());
    }
    let _ = std::fs::remove_dir_all(&src);
}

#[test]
fn f2fs_reads_compressed_sload_volumes() {
    let src = temp_dir("read-comp");
    make_host_tree(&src);
    let want = host_tree(&src);
    for alg in ["LZO", "LZ4", "zstd", "LZO-RLE"] {
        let Some(img) = Image::new(
            &format!("comp-{alg}"),
            128,
            &["-O", "extra_attr,compression"],
        ) else {
            return;
        };
        if !img.sload(&src, &["-c", "-a", alg]) {
            eprintln!("skipping {alg}: sload cannot compress with it");
            continue;
        }
        img.assert_clean("sload");
        let fs = img.open_ro();
        assert_same(&want, &engine_tree(&*fs), alg);
    }
    let _ = std::fs::remove_dir_all(&src);
}
