//! LUKS with Serpent and Twofish and with the RIPEMD-160 hash: known
//! answers (kernel `crypto/testmgr.h`, RFC 2286, RIPEMD-160 paper) and
//! containers made by `cryptsetup`, judged by `cryptsetup luksDump` (the
//! master key every key-slot cipher, KDF hash and AF hash must find) and by
//! the kernel's own ciphers through AF_ALG (tools/luks_algif.py).

use rawfscore::crypto::hash::{Hmac, HashAlg, digest};
use rawfscore::crypto::modes::{Alg, XtsAny};
use rawfscore::crypto::serpent::Serpent;
use rawfscore::crypto::twofish::Twofish;
use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_luks::Header;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PASS: &[u8] = b"correct horse battery";

fn h(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn luks_ripemd160_known_answers() {
    for (m, d) in [
        (&b""[..], "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
        (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
    ] {
        assert_eq!(hex(&digest(HashAlg::Ripemd160, m)), d);
    }
    // RFC 2286
    let m = Hmac::new(HashAlg::Ripemd160, &[0x0b; 20]);
    assert_eq!(hex(&m.mac(&[b"Hi There"])), "24cb4bd67d20fc1a5d2ed7732dcc39377f0a5668");
    let m = Hmac::new(HashAlg::Ripemd160, b"Jefe");
    assert_eq!(hex(&m.mac(&[b"what do ya want for nothing?"])), "dda6c0213a485a9e24f4742064a7f033b43c4069");
}

#[test]
fn luks_serpent_twofish_known_answers() {
    // crypto/testmgr.h serpent_tv_template (the Linux byte order)
    let pt: [u8; 16] = h("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    for (key, ct) in [
        (vec![], "1207fcce9bd0d6476ae98fbed143a0e2"),
        ((0..16u8).collect::<Vec<u8>>(), "4c7d8a328072a22c823e4a1f3acda16d"),
        ((0..32u8).collect::<Vec<u8>>(), "de269ff833e432b85b2e88d2701ce75c"),
    ] {
        let s = Serpent::new(&key).unwrap();
        let mut b = pt;
        s.encrypt_block(&mut b);
        assert_eq!(hex(&b), ct);
        s.decrypt_block(&mut b);
        assert_eq!(b, pt);
    }
    // Twofish paper, zero plaintext
    for (key, ct) in [
        (vec![0u8; 16], "9f589f5cf6122c32b6bfec2f2ae8c35a"),
        (h("0123456789abcdeffedcba98765432100011223344556677"), "cfd1d2e5a9be9cdf501f13b892bd2248"),
        (
            h("0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff"),
            "37527be0052334b89f0cfccae87cfa20",
        ),
    ] {
        let t = Twofish::new(&key).unwrap();
        let mut b = [0u8; 16];
        t.encrypt_block(&mut b);
        assert_eq!(hex(&b), ct);
        t.decrypt_block(&mut b);
        assert_eq!(b, [0u8; 16]);
    }
    // XTS (kernel tests of xts(serpent) and xts(twofish), zero key and IV)
    for (alg, ct) in [
        (Alg::Serpent, "e108b81d2cf53364c81204c7b370e8c46a31c5f300cab916dee27766f7fe6208"),
        (Alg::Twofish, "4bc9444a11a3efac3074e44452779743a760b2452ef900909faafd896e9d4ae0"),
    ] {
        let x = XtsAny::new(alg, &[0u8; 32]).unwrap();
        let mut d = [0u8; 32];
        x.encrypt(&[0u8; 16], &mut d).unwrap();
        assert_eq!(hex(&d), ct);
    }
}

// ----------------------------------------------------- cryptsetup containers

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
    let p = std::env::temp_dir().join(format!("rawfs-lukscipher-{name}-{}", std::process::id()));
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

/// `Some(true)` done, `None` the kernel has no such cipher.
fn algif(op: &str, img: &Path, mk: &[u8], spec: &str, poff: u64, sector: u64, file: &Path, start: u64, len: u64) -> Option<()> {
    let tool = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/luks_algif.py");
    let st = Command::new("python3")
        .arg("-I")
        .arg(&tool)
        .args([op, img.to_str().unwrap(), &hex(mk), spec, &poff.to_string(), &sector.to_string(), "0", file.to_str().unwrap(), &start.to_string(), &len.to_string()])
        .status()
        .unwrap();
    match st.code() {
        Some(0) => Some(()),
        Some(77) => None,
        _ => panic!("luks_algif {op} failed"),
    }
}

struct Case {
    name: &'static str,
    args: &'static [&'static str],
    spec: &'static str,
    sector: u64,
}

const CASES: &[Case] = &[
    Case {
        name: "l1-serpent-xts-ripemd160",
        args: &["--type", "luks1", "--cipher", "serpent-xts-plain64", "--key-size", "512", "--hash", "ripemd160", "--pbkdf-force-iterations", "1000"],
        spec: "serpent-xts-plain64",
        sector: 512,
    },
    Case {
        name: "l1-twofish-xts-sha256",
        args: &["--type", "luks1", "--cipher", "twofish-xts-plain64", "--key-size", "256", "--hash", "sha256", "--pbkdf-force-iterations", "1000"],
        spec: "twofish-xts-plain64",
        sector: 512,
    },
    Case {
        name: "l1-serpent-cbc-essiv",
        args: &["--type", "luks1", "--cipher", "serpent-cbc-essiv:sha256", "--key-size", "256", "--hash", "sha1", "--pbkdf-force-iterations", "1000"],
        spec: "serpent-cbc-essiv:sha256",
        sector: 512,
    },
    Case {
        name: "l1-twofish-cbc-plain64-128",
        args: &["--type", "luks1", "--cipher", "twofish-cbc-plain64", "--key-size", "128", "--hash", "ripemd160", "--pbkdf-force-iterations", "1000"],
        spec: "twofish-cbc-plain64",
        sector: 512,
    },
    Case {
        name: "l2-serpent-xts-4k",
        args: &["--type", "luks2", "--cipher", "serpent-xts-plain64", "--key-size", "512", "--sector-size", "4096", "--pbkdf", "pbkdf2", "--hash", "sha512", "--pbkdf-force-iterations", "1000"],
        spec: "serpent-xts-plain64",
        sector: 4096,
    },
    Case {
        name: "l2-twofish-xts-ripemd160",
        args: &["--type", "luks2", "--cipher", "twofish-xts-plain64", "--key-size", "512", "--sector-size", "512", "--pbkdf", "pbkdf2", "--hash", "ripemd160", "--pbkdf-force-iterations", "1000"],
        spec: "twofish-xts-plain64",
        sector: 512,
    },
    Case {
        name: "l2-twofish-cbc-essiv-192",
        args: &["--type", "luks2", "--cipher", "twofish-cbc-essiv:sha256", "--key-size", "192", "--sector-size", "512", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"],
        spec: "twofish-cbc-essiv:sha256",
        sector: 512,
    },
    Case {
        name: "l2-serpent-cbc-plain64-argon",
        args: &["--type", "luks2", "--cipher", "serpent-cbc-plain64", "--key-size", "256", "--sector-size", "512", "--pbkdf", "argon2id", "--pbkdf-memory", "32768", "--pbkdf-parallel", "2", "--pbkdf-force-iterations", "4"],
        spec: "serpent-cbc-plain64",
        sector: 512,
    },
];

#[test]
fn luks_serpent_twofish_ripemd_match_cryptsetup_and_the_kernel() {
    if !have("cryptsetup") || !have("python3") {
        return;
    }
    for c in CASES {
        let img = scratch(c.name);
        std::fs::File::create(&img).unwrap().set_len(24 << 20).unwrap();
        let mut a = vec!["luksFormat", "--batch-mode", "--key-file", "-"];
        a.extend_from_slice(c.args);
        a.push(img.to_str().unwrap());
        let (ok, out) = crypt(&a);
        if !ok {
            // libcryptsetup could not use the cipher on this machine
            assert!(
                std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(),
                "{}: luksFormat: {}",
                c.name,
                String::from_utf8_lossy(&out)
            );
            eprintln!("skipping {}: {}", c.name, String::from_utf8_lossy(&out).trim());
            continue;
        }
        let kf = scratch("mk");
        let (ok, out) = crypt(&["luksDump", "--dump-volume-key", "--volume-key-file", kf.to_str().unwrap(), "--key-file", "-", img.to_str().unwrap()]);
        assert!(ok, "{}: luksDump: {}", c.name, String::from_utf8_lossy(&out));
        let want = std::fs::read(&kf).unwrap();
        let _ = std::fs::remove_file(&kf);

        let hd = Header::read(&*src(&img, false), 0).unwrap();
        let mk = hd.master_key(&*src(&img, false), 0, PASS).unwrap().unwrap_or_else(|| panic!("{}: passphrase", c.name));
        assert_eq!(hex(mk.as_bytes()), hex(&want), "{}: master key", c.name);
        assert!(hd.master_key(&*src(&img, false), 0, b"wrong").unwrap().is_none(), "{}: wrong passphrase", c.name);

        let poff = hd.info().payload_offset;
        let plain = pattern(1 << 20, 11);
        let pf = scratch("plain");
        std::fs::write(&pf, &plain).unwrap();
        // the kernel's cipher writes, the engine reads
        if algif("enc", &img, &want, c.spec, poff, c.sector, &pf, 0, 1 << 20).is_none() {
            assert!(std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(), "{}: no AF_ALG cipher", c.name);
            eprintln!("skipping the payload of {}: the kernel has no such cipher", c.name);
            let _ = std::fs::remove_file(&img);
            continue;
        }
        let s = hd.open(src(&img, true), 0, mk.as_bytes()).unwrap();
        let mut got = vec![0u8; 1 << 20];
        assert_eq!(s.read_at(0, &mut got).unwrap(), got.len());
        assert!(got == plain, "{}: the engine's read differs from the kernel's ciphertext", c.name);
        // the engine writes, the kernel reads
        let new = pattern(20_000, 5);
        assert_eq!(s.write_at(1_000_123, &new).unwrap(), new.len());
        s.flush().unwrap();
        let out = scratch("out");
        algif("dec", &img, &want, c.spec, poff, c.sector, &out, 0, 1 << 20).unwrap();
        let dec = std::fs::read(&out).unwrap();
        let mut expect = plain.clone();
        expect[1_000_123..1_000_123 + new.len()].copy_from_slice(&new);
        assert!(dec == expect, "{}: the kernel's read differs from the engine's write", c.name);
        for p in [&img, &pf, &out] {
            let _ = std::fs::remove_file(p);
        }
    }
}
