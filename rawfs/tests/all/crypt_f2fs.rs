//! fscrypt on F2FS: images made by the Linux kernel, read with raw keys.

use crate::crypt_common::*;
use rawfscore::disk::FileSource;
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_engine::{self, Engine};

fn open(img: &str) -> Option<Box<dyn Engine>> {
    let p = fixture(img)?;
    let src = FileSource::open(p.to_str().unwrap()).unwrap();
    Some(
        fs_engine::open("f2fs", Box::new(src), 0, false)
            .unwrap()
            .expect("open"),
    )
}

fn run(img: &str, man: &str) {
    let (Some(mut fs), Some(m)) = (open(img), manifest(man)) else {
        return;
    };
    run_locked_and_unlock::<dyn Engine>(&mut *fs, &m, |fs, d| {
        check_folder(fs as &dyn FileSystem, d, &|_| None)
    });
}

#[test]
fn crypt_f2fs_v1_and_v2() {
    run("f2fs-crypt.img", "f2fs-crypt.manifest");
}

#[test]
fn crypt_f2fs_iv_ino_lblk() {
    run("f2fs-crypt-ino.img", "f2fs-crypt-ino.manifest");
}
