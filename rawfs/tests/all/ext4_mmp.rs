//! Multi-mount protection: a volume with `mmp` is taken the way the kernel
//! takes it, kept marked while it is open and given back clean.

use std::time::Duration;

use rawfscore::disk::FileSource;
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions, mmp};

use crate::ext4_meta::kernel;
use crate::ext4_safety::{Image, have_tools, pattern};

const CLEAN: u32 = 0xFF4D_4D50;

/// Sequence number and node name in the MMP block, read from the file.
fn seq_of(img: &Image) -> (u32, String) {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(img.path()).unwrap();
    let mut sb = [0u8; 1024];
    f.seek(SeekFrom::Start(1024)).unwrap();
    f.read_exact(&mut sb).unwrap();
    let block = u64::from_le_bytes(sb[0x168..0x170].try_into().unwrap());
    let bs = 1024u64 << u32::from_le_bytes(sb[0x18..0x1C].try_into().unwrap());
    let mut mmp = [0u8; 1024];
    f.seek(SeekFrom::Start(block * bs)).unwrap();
    f.read_exact(&mut mmp).unwrap();
    let node = String::from_utf8_lossy(&mmp[16..80])
        .trim_end_matches('\0')
        .to_string();
    (u32::from_le_bytes(mmp[4..8].try_into().unwrap()), node)
}

/// CRC-32C as the kernel keeps it (no final inversion), bit by bit.
fn crc32c_raw(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// Writes a sequence number into the MMP block, as another system would.
fn set_seq(img: &Image, seq: u32) {
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(img.path())
        .unwrap();
    let mut sb = [0u8; 1024];
    f.seek(SeekFrom::Start(1024)).unwrap();
    f.read_exact(&mut sb).unwrap();
    let block = u64::from_le_bytes(sb[0x168..0x170].try_into().unwrap());
    let bs = 1024u64 << u32::from_le_bytes(sb[0x18..0x1C].try_into().unwrap());
    let mut mmp = [0u8; 1024];
    f.seek(SeekFrom::Start(block * bs)).unwrap();
    f.read_exact(&mut mmp).unwrap();
    mmp[4..8].copy_from_slice(&seq.to_le_bytes());
    if u32::from_le_bytes(sb[0x64..0x68].try_into().unwrap()) & 0x400 != 0 {
        let seed = crc32c_raw(0xFFFF_FFFF, &sb[0x68..0x78]);
        let c = crc32c_raw(seed, &mmp[..1020]);
        mmp[1020..].copy_from_slice(&c.to_le_bytes());
    }
    f.seek(SeekFrom::Start(block * bs)).unwrap();
    f.write_all(&mmp).unwrap();
    f.sync_all().unwrap();
}

fn try_open(img: &Image) -> rawfscore::fs_core::Result<Ext4Fs> {
    let s = FileSource::open_rw(img.path().to_str().unwrap()).expect("open rw");
    let opts = OpenOptions {
        allow_dirty: false,
        writable: true,
    };
    Ext4Fs::open(Box::new(s), 0, &opts)
}

fn run(name: &str, mkfs: &[&str]) {
    let img = Image::new(name, 64, mkfs);
    let (seq, _) = seq_of(&img);
    assert_eq!(seq, CLEAN, "{name}: a new volume is clean");

    // Taken, written, given back clean.
    {
        let mut fs = img.open();
        let (held, node) = seq_of(&img);
        assert_ne!(held, CLEAN, "{name}: marked while open");
        assert!(node.contains("RawFSManager"), "{name}: {node}");
        fs.write_file("/note", &pattern(300_000, 3)).expect("write");
        fs.make_dir("/d").expect("mkdir");
    }
    assert_eq!(seq_of(&img).0, CLEAN, "{name}: clean after closing");
    img.assert_clean(name);

    // Marked in use by someone, then still: taken after the wait.
    set_seq(&img, 12345);
    {
        let fs = try_open(&img).unwrap_or_else(|e| panic!("{name}: stale mark: {e}"));
        assert_ne!(seq_of(&img).0, 12345);
        drop(fs);
    }
    assert_eq!(seq_of(&img).0, CLEAN);

    // Being checked by e2fsck: refused, and left as it was.
    set_seq(&img, 0xE24D4D50);
    let refused = try_open(&img);
    assert!(refused.is_err(), "{name}: fsck mark must refuse");
    assert_eq!(seq_of(&img).0, 0xE24D_4D50, "{name}: left untouched");
    set_seq(&img, 0xFF4D4D50);

    // Another system takes the volume while it is open: the next write stops.
    let mut first = img.open();
    let seq_before = seq_of(&img).0;
    set_seq(&img, 777);
    let err = first.write_file("/late", b"x").expect_err("must stop");
    assert!(err.to_string().contains("another system"), "{name}: {err}");
    assert_eq!(seq_of(&img).0, 777, "{name}: the other's number stays");
    assert_ne!(seq_before, 777);
    drop(first);
    assert_eq!(seq_of(&img).0, 777, "{name}: not ours: not given back");
    set_seq(&img, 0xFF4D4D50);

    // The kernel mounts what was written.
    let back = kernel(
        img.path(),
        "import sys; d=open(sys.argv[1]+'/note','rb').read(); print(len(d), d[:4].hex())",
    );
    if let Some(out) = back {
        let want = pattern(300_000, 3);
        assert_eq!(
            out.trim(),
            format!("300000 {}", hex(&want[..4])),
            "{name}: kernel reads it"
        );
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn volumes_with_mmp_are_taken_kept_and_given_back() {
    if !have_tools() {
        return;
    }
    mmp::set_wait(Some(Duration::from_millis(60)));
    run("mmp-csum", &["-O", "mmp"]);
    run("mmp-nocsum", &["-O", "mmp,^metadata_csum"]);
}

#[test]
fn an_idle_volume_keeps_its_hold_moving() {
    if !have_tools() {
        return;
    }
    mmp::set_wait(Some(Duration::from_millis(60)));
    let img = Image::new("mmp-idle", 64, &["-O", "mmp"]);
    let fs = img.open();
    assert!(fs.holds_mmp());
    let (first, _) = seq_of(&img);
    // Too soon: nothing changes (half of the 5 s interval has not passed).
    fs.keep_alive().expect("tick");
    assert_eq!(seq_of(&img).0, first, "no write before half the interval");
    std::thread::sleep(Duration::from_millis(2600));
    fs.keep_alive().expect("tick");
    let (second, _) = seq_of(&img);
    assert_ne!(second, first, "the number moves while idle");
    // Another system takes it: the idle tick notices.
    set_seq(&img, 4242);
    let err = fs.keep_alive().expect_err("lost");
    assert!(err.to_string().contains("another system"), "{err}");
    drop(fs);
    assert_eq!(seq_of(&img).0, 4242, "not ours: left alone");
}
