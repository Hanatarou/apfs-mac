//! MBR tables with an extended partition and its chain of logical ones.

use rawfscore::disk::{FileSource, gpt::scan_partitions};

const SS: u64 = 512;

fn entry(t: u8, lba: u32, sectors: u32) -> [u8; 16] {
    let mut e = [0u8; 16];
    e[4] = t;
    e[8..12].copy_from_slice(&lba.to_le_bytes());
    e[12..16].copy_from_slice(&sectors.to_le_bytes());
    e
}

fn sector(image: &mut [u8], lba: u64, entries: &[[u8; 16]]) {
    let at = (lba * SS) as usize;
    for (i, e) in entries.iter().enumerate() {
        image[at + 446 + i * 16..at + 462 + i * 16].copy_from_slice(e);
    }
    image[at + 510] = 0x55;
    image[at + 511] = 0xAA;
}

/// Marks the start of a partition as an ext filesystem (magic only).
fn ext(image: &mut [u8], lba: u64, compat: u32) {
    let sb = (lba * SS) as usize + 1024;
    image[sb + 56..sb + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
    image[sb + 76..sb + 80].copy_from_slice(&1u32.to_le_bytes());
    image[sb + 92..sb + 96].copy_from_slice(&compat.to_le_bytes());
}

fn btrfs(image: &mut [u8], lba: u64) {
    let at = (lba * SS) as usize + 0x10040;
    image[at..at + 8].copy_from_slice(b"_BHRfS_M");
}

fn ntfs(image: &mut [u8], lba: u64) {
    let at = (lba * SS) as usize + 3;
    image[at..at + 8].copy_from_slice(b"NTFS    ");
}

fn scan(name: &str, image: &[u8]) -> Vec<(usize, u64, u64, Option<String>)> {
    let mut path = std::env::temp_dir();
    path.push(format!("rawfsmanager-{name}-{}", std::process::id()));
    std::fs::write(&path, image).expect("write");
    let src = FileSource::open(path.to_str().unwrap()).expect("open");
    let found = scan_partitions(&src)
        .into_iter()
        .map(|p| (p.index, p.start_offset, p.size_bytes, p.fs_guess))
        .collect();
    let _ = std::fs::remove_file(path);
    found
}

#[test]
fn logical_partitions_in_an_extended_one_are_found() {
    // ntfs, then an extended partition holding ext3, btrfs and ext2.
    let mut img = vec![0u8; 64 << 20];
    let ext_start = 40_000u32;
    sector(
        &mut img,
        0,
        &[entry(0x07, 2048, 30_000), entry(0x0F, ext_start, 80_000)],
    );
    ntfs(&mut img, 2048);
    // Chain: each EBR sits at the start of its own area; the first at the
    // start of the extended partition, the others relative to it.
    let ebr = [
        ext_start as u64,
        ext_start as u64 + 20_000,
        ext_start as u64 + 40_000,
    ];
    sector(
        &mut img,
        ebr[0],
        &[entry(0x83, 2048, 16_000), entry(0x05, 20_000, 20_000)],
    );
    sector(
        &mut img,
        ebr[1],
        &[entry(0x83, 2048, 16_000), entry(0x05, 40_000, 20_000)],
    );
    sector(&mut img, ebr[2], &[entry(0x83, 2048, 16_000)]);
    ext(&mut img, ebr[0] + 2048, 0x4);
    btrfs(&mut img, ebr[1] + 2048);
    ext(&mut img, ebr[2] + 2048, 0);

    let parts = scan("logical", &img);
    let guess: Vec<_> = parts
        .iter()
        .map(|p| p.3.clone().unwrap_or_default())
        .collect();
    assert_eq!(guess, ["ntfs", "ext3", "btrfs", "ext2"], "{parts:?}");
    assert_eq!(
        parts.iter().map(|p| p.0).collect::<Vec<_>>(),
        [1, 2, 3, 4],
        "numbered in order"
    );
    assert_eq!(parts[1].1, (ebr[0] + 2048) * SS);
    assert_eq!(parts[2].1, (ebr[1] + 2048) * SS);
    assert_eq!(parts[3].2, 16_000 * SS);
}

#[test]
fn a_broken_or_looping_chain_ends() {
    let mut img = vec![0u8; 8 << 20];
    sector(&mut img, 0, &[entry(0x05, 100, 10_000)]);
    // The only EBR links to itself.
    sector(&mut img, 100, &[entry(0x83, 10, 1000), entry(0x05, 0, 0)]);
    let parts = scan("loop", &img);
    assert_eq!(parts.len(), 1, "{parts:?}");
    // A link to a sector that is not an EBR stops the chain too.
    let mut img = vec![0u8; 8 << 20];
    sector(&mut img, 0, &[entry(0x05, 100, 10_000)]);
    sector(
        &mut img,
        100,
        &[entry(0x83, 10, 1000), entry(0x05, 500, 100)],
    );
    let parts = scan("broken", &img);
    assert_eq!(parts.len(), 1, "{parts:?}");
}
