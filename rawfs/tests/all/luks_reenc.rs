//! LUKS2 volumes with a `reencrypt` key slot (online reencryption state):
//! the engine reads the plaintext the volume had before, through the
//! segments the header lists, and refuses to write. The state is made by
//! `cryptsetup reencrypt --init-only` (the metadata of a reencryption that
//! has not moved yet; the hotzone recovery itself is covered by the unit
//! tests of `fs_luks_reenc.rs`, which build every resilience mode by hand).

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

fn scratch(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("rawfs-luksreenc-{name}-{}", std::process::id()));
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn luks_reencrypt_state_reads_and_refuses_writes() {
    if !have("cryptsetup") || !have("python3") {
        return;
    }
    for (name, resilience) in [("checksum", "checksum"), ("journal", "journal"), ("none", "none")] {
        let img = scratch(name);
        std::fs::File::create(&img).unwrap().set_len(24 << 20).unwrap();
        let (ok, out) = crypt(&[
            "luksFormat", "--batch-mode", "--key-file", "-", "--type", "luks2", "--cipher", "aes-xts-plain64",
            "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", img.to_str().unwrap(),
        ]);
        assert!(ok, "luksFormat: {}", String::from_utf8_lossy(&out));
        // plaintext written with the engine's own (judged elsewhere) cipher path
        let hd = Header::read(&*src(&img, false), 0).unwrap();
        let mk = hd.master_key(&*src(&img, false), 0, PASS).unwrap().expect("passphrase");
        let plain = pattern(2 << 20, 21);
        {
            let s = hd.open(src(&img, true), 0, mk.as_bytes()).unwrap();
            assert_eq!(s.write_at(0, &plain).unwrap(), plain.len());
            s.flush().unwrap();
        }
        // the reencryption is initialised (new cipher, new volume key), not run
        let (ok, out) = crypt(&[
            "reencrypt", "--batch-mode", "--key-file", "-", "--init-only", "--resilience", resilience,
            "--cipher", "aes-cbc-essiv:sha256", "--key-size", "256", img.to_str().unwrap(),
        ]);
        if !ok {
            assert!(
                std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(),
                "{name}: reencrypt --init-only: {}",
                String::from_utf8_lossy(&out)
            );
            eprintln!("skipping {name}: {}", String::from_utf8_lossy(&out).trim());
            let _ = std::fs::remove_file(&img);
            continue;
        }
        let hd = Header::read(&*src(&img, false), 0).unwrap();
        let mk = hd
            .master_key(&*src(&img, false), 0, PASS)
            .unwrap()
            .unwrap_or_else(|| panic!("{name}: the passphrase must open both volume keys"));
        let s = hd.open(src(&img, true), 0, mk.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut got = vec![0u8; plain.len()];
        assert_eq!(s.read_at(0, &mut got).unwrap(), got.len(), "{name}");
        assert_eq!(hex(&got[..64]), hex(&plain[..64]), "{name}: start");
        assert!(got == plain, "{name}: plaintext through the reencrypt state");
        assert!(s.write_at(0, b"x").is_err(), "{name}: writing must be refused");
        let _ = std::fs::remove_file(&img);
    }
}
