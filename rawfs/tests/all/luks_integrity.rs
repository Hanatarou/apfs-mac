//! LUKS2 with dm-integrity (authenticated disk encryption), judged by the
//! kernel: the volume is opened by `cryptsetup` (which needs root and the
//! dm-crypt and dm-integrity modules), data written through the mapping must
//! read back through the engine, data the engine writes must read back
//! through the mapping, and a flipped bit in the image is an error for the
//! engine, never plaintext.

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_luks::Header;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PASS: &[u8] = b"correct horse battery";

fn have(t: &str) -> bool {
    let ok = Command::new(t)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();
    if !ok {
        assert!(std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(), "{t} is required (RAWFS_REQUIRE_TOOLS)");
        eprintln!("skipping: {t} not installed");
    }
    ok
}

fn is_root() -> bool {
    let ok = Command::new("id").arg("-u").output().map(|o| o.stdout == b"0\n").unwrap_or(false);
    if !ok {
        assert!(std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(), "root is required (RAWFS_REQUIRE_TOOLS)");
        eprintln!("skipping: dm-integrity needs root");
    }
    ok
}

fn scratch(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("rawfs-luksint-{name}-{}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn crypt(args: &[&str]) -> (bool, Vec<u8>) {
    let mut c = Command::new("cryptsetup")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(PASS).unwrap();
    let o = c.wait_with_output().unwrap();
    let mut out = o.stdout;
    out.extend_from_slice(&o.stderr);
    (o.status.success(), out)
}

fn src(img: &Path, rw: bool) -> Box<dyn DiskSource> {
    let p = img.to_str().unwrap();
    Box::new(if rw { FileSource::open_rw(p) } else { FileSource::open(p) }.unwrap())
}

fn pattern(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761).wrapping_add(12345);
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 11) as u8
        })
        .collect()
}

struct Case {
    name: &'static str,
    args: &'static [&'static str],
}

const CASES: &[Case] = &[
    Case {
        name: "hmac-sha256-xts",
        args: &["--type", "luks2", "--cipher", "aes-xts-plain64", "--key-size", "512", "--integrity", "hmac-sha256", "--sector-size", "4096", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"],
    },
    Case {
        name: "hmac-sha512-cbc-512",
        args: &["--type", "luks2", "--cipher", "aes-cbc-plain64", "--key-size", "256", "--integrity", "hmac-sha512", "--sector-size", "512", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"],
    },
    Case {
        name: "gcm-random",
        args: &["--type", "luks2", "--cipher", "aes-gcm-random", "--key-size", "256", "--integrity", "aead", "--sector-size", "4096", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"],
    },
    Case {
        name: "chacha20-poly1305",
        args: &["--type", "luks2", "--cipher", "chacha20-random", "--key-size", "256", "--integrity", "poly1305", "--sector-size", "512", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"],
    },
    Case {
        name: "xts-cmac-aes",
        args: &["--type", "luks2", "--cipher", "aes-xts-plain64", "--key-size", "640", "--integrity", "cmac(aes)", "--sector-size", "512", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"],
    },
    Case {
        name: "xts-random-hmac-sha256",
        args: &["--type", "luks2", "--cipher", "aes-xts-random", "--key-size", "512", "--integrity", "hmac-sha256", "--sector-size", "4096", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"],
    },
];

/// Reads `len` bytes at `off` of the opened mapping.
fn dev_read(dev: &str, off: u64, len: usize) -> Vec<u8> {
    let o = Command::new("dd")
        .args([format!("if={dev}"), "bs=512".to_string(), format!("skip={}", off / 512), format!("count={}", len / 512), "status=none".to_string()])
        .output()
        .unwrap();
    assert!(o.status.success(), "dd read");
    o.stdout
}

fn dev_write(dev: &str, off: u64, data: &[u8]) {
    let mut c = Command::new("dd")
        .args([format!("of={dev}"), "bs=512".to_string(), format!("seek={}", off / 512), "conv=notrunc,fsync".to_string(), "status=none".to_string()])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(data).unwrap();
    assert!(c.wait().unwrap().success(), "dd write");
}

#[test]
fn luks_integrity_matches_the_kernel() {
    if !have("cryptsetup") || !have("dd") || !is_root() {
        return;
    }
    for c in CASES {
        let img = scratch(c.name);
        std::fs::File::create(&img).unwrap().set_len(64 << 20).unwrap();
        let mut a = vec!["luksFormat", "--batch-mode", "--key-file", "-"];
        a.extend_from_slice(c.args);
        a.push(img.to_str().unwrap());
        let (ok, out) = crypt(&a);
        if !ok {
            // cryptsetup's LUKS2 only formats hmac(*), poly1305 and aead; cmac(aes) is
            // not something any cryptsetup can make, so that case is a tool limit
            let tool_limit = String::from_utf8_lossy(&out).contains("No known integrity specification");
            assert!(
                tool_limit || std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(),
                "{}: luksFormat: {}",
                c.name,
                String::from_utf8_lossy(&out)
            );
            eprintln!("skipping {}: {}", c.name, String::from_utf8_lossy(&out).trim());
            let _ = std::fs::remove_file(&img);
            continue;
        }
        let map = format!("rawfs-int-{}-{}", c.name, std::process::id());
        let dev = format!("/dev/mapper/{map}");
        let (ok, out) = crypt(&["open", "--key-file", "-", img.to_str().unwrap(), &map]);
        assert!(ok, "{}: open: {}", c.name, String::from_utf8_lossy(&out));
        let plain = pattern(1 << 20, 3);
        dev_write(&dev, 0, &plain);
        let (ok, _) = crypt(&["close", &map]);
        assert!(ok);

        let hd = Header::read(&*src(&img, false), 0).unwrap();
        let mk = hd.master_key(&*src(&img, false), 0, PASS).unwrap().expect("passphrase");
        let s = hd.open(src(&img, true), 0, mk.as_bytes()).unwrap_or_else(|e| panic!("{}: {e}", c.name));
        let mut got = vec![0u8; 1 << 20];
        assert_eq!(s.read_at(0, &mut got).unwrap(), got.len());
        assert!(got == plain, "{}: the engine's read differs from what the kernel wrote", c.name);
        // the engine writes through the journal; the kernel must accept it
        let new = pattern(30_000, 8);
        assert_eq!(s.write_at(100_001, &new).unwrap(), new.len());
        s.flush().unwrap();
        drop(s);
        let (ok, out) = crypt(&["open", "--key-file", "-", img.to_str().unwrap(), &map]);
        assert!(ok, "{}: reopen: {}", c.name, String::from_utf8_lossy(&out));
        let mut expect = plain.clone();
        expect[100_001..100_001 + new.len()].copy_from_slice(&new);
        let back = dev_read(&dev, 0, 1 << 20);
        let (ok, _) = crypt(&["close", &map]);
        assert!(ok);
        assert!(back == expect, "{}: the kernel's read differs from the engine's write", c.name);

        // flipped bits in the image are read errors
        let mut raw = std::fs::read(&img).unwrap();
        let poff = hd.info().payload_offset as usize;
        // (a byte every 1021 bytes of the second half: data or tags are hit)
        let mut at = poff + (8 << 20);
        while at < raw.len() {
            raw[at] ^= 0x40;
            at += 1021;
        }
        std::fs::write(&img, &raw).unwrap();
        let s = hd.open(src(&img, false), 0, mk.as_bytes()).unwrap();
        let size = s.size().unwrap();
        let mut all = vec![0u8; 64 * 1024];
        let mut bad = 0;
        let mut off = 0;
        while off < size {
            let n = (all.len() as u64).min(size - off) as usize;
            if s.read_at(off, &mut all[..n]).is_err() {
                bad += 1;
            }
            off += n as u64;
        }
        assert!(bad >= 1, "{}: a flipped bit must be a read error", c.name);
        let _ = std::fs::remove_file(&img);
    }
}
