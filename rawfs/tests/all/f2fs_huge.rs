//! A volume of 9 TiB (4.7 million main segments, a sparse image): the
//! writer used to refuse everything over 8 TiB. fsck.f2fs is the judge.

use std::io::Cursor;

use crate::f2fs_roundtrip::put;
use crate::f2fs_util::*;

#[test]
fn f2fs_nine_tib_volume_is_written() {
    let Some(img) = Image::new("huge", 9 << 20, &[]) else {
        return;
    };
    let (ok, text) = run("fsck.f2fs", &["-f", "--dry-run", img.path_str()]);
    assert!(ok, "fsck.f2fs rejects the fresh volume: {text}");
    let mut model = {
        let fs = img.open_ro();
        engine_tree(&*fs)
    };
    let mut fs = img.open_rw();
    assert!(fs.writable());
    put(&mut *fs, &mut model, "/small.txt", b"over eight tebibytes\n".to_vec());
    put(&mut *fs, &mut model, "/big.bin", pattern(5 << 20, 7));
    fs.make_dir("/d").unwrap();
    fs.make_dir("/d/e").unwrap();
    put(&mut *fs, &mut model, "/d/e/x.bin", pattern(300_000, 3));
    let data = pattern(70_000, 9);
    fs.write_from("/d/y.bin", data.len() as u64, &mut Cursor::new(&data)).unwrap();
    fs.delete("/small.txt", false).unwrap();
    drop(fs);
    let (ok, text) = run("fsck.f2fs", &["-f", "--dry-run", img.path_str()]);
    let bad = text.lines().any(|l| l.contains("[ERROR]") || l.contains("[Fail]") || l.contains("Fixing"));
    assert!(ok && !bad, "fsck.f2fs after writing a 9 TiB volume:\n{text}");
    let fs = img.open_ro();
    assert_eq!(fs.read_file_all("/big.bin", 1 << 30).unwrap(), pattern(5 << 20, 7));
    assert_eq!(fs.read_file_all("/d/y.bin", 1 << 30).unwrap(), data);
    assert!(fs.read_file_all("/small.txt", 1 << 20).is_err());
}
