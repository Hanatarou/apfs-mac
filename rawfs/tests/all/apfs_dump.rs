//! `APFS_DUMP=image cargo test --test all apfs_dump -- --nocapture` prints
//! the records of an image (diagnostic, does nothing otherwise).

#[test]
fn apfs_dump() {
    if let Ok(p) = std::env::var("APFS_DUMP") {
        let fs = crate::apfs_common::open_ro(std::path::Path::new(&p));
        println!("{}", fs.debug_dump());
    }
}
