//! LUKS1 / LUKS2 containers made by `cryptsetup`: the master key the engine
//! derives must be the one `cryptsetup luksDump --dump-volume-key` prints
//! (this covers PBKDF2, Argon2i and Argon2id, the AF splitter and every
//! key-slot cipher), and the payload cipher is judged by python's
//! `cryptography` (tools/luks_judge.py), not by the engine's own code.

use rawfscore::disk::{DiskSource, FileSource};
use rawfscore::fs_core::FileSystem;
use rawfscore::fs_ext4::{Ext4Fs, OpenOptions};
use rawfscore::fs_luks::{Header, unlock};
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
        assert!(
            std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(),
            "{t} is required (RAWFS_REQUIRE_TOOLS)"
        );
        eprintln!("skipping: {t} not installed");
    }
    ok
}

fn tools_ok() -> bool {
    have("cryptsetup") && have("python3") && {
        let ok = Command::new("python3")
            .args(["-c", "import cryptography"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            assert!(std::env::var_os("RAWFS_REQUIRE_TOOLS").is_none(), "python cryptography");
        }
        ok
    }
}

fn scratch(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("rawfs-luks-{name}-{}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn crypt(args: &[&str], pass: &[u8]) -> (bool, Vec<u8>) {
    let mut c = Command::new("cryptsetup")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(pass).unwrap();
    let o = c.wait_with_output().unwrap();
    let mut out = o.stdout;
    out.extend_from_slice(&o.stderr);
    (o.status.success(), out)
}

struct Case {
    name: &'static str,
    args: &'static [&'static str],
    /// The cipher spec as the judge wants it.
    cipher: &'static str,
    sector: u64,
}

const CASES: &[Case] = &[
    Case {
        name: "l1-xts-sha256",
        args: &["--type", "luks1", "--cipher", "aes-xts-plain64", "--key-size", "512", "--hash", "sha256", "--pbkdf-force-iterations", "1000"],
        cipher: "xts-plain64",
        sector: 512,
    },
    Case {
        name: "l1-xts128-sha1",
        args: &["--type", "luks1", "--cipher", "aes-xts-plain64", "--key-size", "256", "--hash", "sha1", "--pbkdf-force-iterations", "1000"],
        cipher: "xts-plain64",
        sector: 512,
    },
    Case {
        name: "l1-cbc-essiv-sha512",
        args: &["--type", "luks1", "--cipher", "aes-cbc-essiv:sha256", "--key-size", "256", "--hash", "sha512", "--pbkdf-force-iterations", "1000"],
        cipher: "cbc-essiv:sha256",
        sector: 512,
    },
    Case {
        name: "l1-cbc-plain64",
        args: &["--type", "luks1", "--cipher", "aes-cbc-plain64", "--key-size", "128", "--hash", "sha256", "--pbkdf-force-iterations", "1000"],
        cipher: "cbc-plain64",
        sector: 512,
    },
    Case {
        name: "l2-pbkdf2-xts",
        args: &["--type", "luks2", "--sector-size", "512", "--pbkdf", "pbkdf2", "--hash", "sha256", "--pbkdf-force-iterations", "1000"],
        cipher: "xts-plain64",
        sector: 512,
    },
    Case {
        name: "l2-pbkdf2-sha512-4k",
        args: &["--type", "luks2", "--pbkdf", "pbkdf2", "--hash", "sha512", "--pbkdf-force-iterations", "1000", "--sector-size", "4096"],
        cipher: "xts-plain64",
        sector: 4096,
    },
    Case {
        name: "l2-argon2i",
        args: &["--type", "luks2", "--sector-size", "512", "--pbkdf", "argon2i", "--pbkdf-memory", "32768", "--pbkdf-parallel", "2", "--pbkdf-force-iterations", "4"],
        cipher: "xts-plain64",
        sector: 512,
    },
    Case {
        name: "l2-argon2id",
        args: &["--type", "luks2", "--sector-size", "512", "--pbkdf", "argon2id", "--pbkdf-memory", "65536", "--pbkdf-parallel", "4", "--pbkdf-force-iterations", "5"],
        cipher: "xts-plain64",
        sector: 512,
    },
    Case {
        name: "l2-argon2id-1lane-4k",
        args: &["--type", "luks2", "--pbkdf", "argon2id", "--pbkdf-memory", "20000", "--pbkdf-parallel", "1", "--pbkdf-force-iterations", "4", "--sector-size", "4096", "--cipher", "aes-xts-plain64", "--key-size", "256"],
        cipher: "xts-plain64",
        sector: 4096,
    },
    Case {
        name: "l2-cbc-plain64",
        args: &["--type", "luks2", "--sector-size", "512", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", "--cipher", "aes-cbc-plain64", "--key-size", "256"],
        cipher: "cbc-plain64",
        sector: 512,
    },
    Case {
        name: "l2-cbc-essiv",
        args: &["--type", "luks2", "--sector-size", "512", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", "--cipher", "aes-cbc-essiv:sha256", "--key-size", "256"],
        cipher: "cbc-essiv:sha256",
        sector: 512,
    },
];

fn format(name: &str, args: &[&str], mib: u64) -> PathBuf {
    let img = scratch(name);
    std::fs::File::create(&img).unwrap().set_len(mib << 20).unwrap();
    let mut a = vec!["luksFormat", "--batch-mode", "--key-file", "-"];
    a.extend_from_slice(args);
    a.push(img.to_str().unwrap());
    let (ok, out) = crypt(&a, PASS);
    assert!(ok, "{name}: luksFormat: {}", String::from_utf8_lossy(&out));
    img
}

/// The master key libcryptsetup finds for `PASS`.
fn dump_key(img: &Path) -> Vec<u8> {
    let kf = scratch("mk");
    let (ok, out) = crypt(
        &["luksDump", "--dump-volume-key", "--volume-key-file", kf.to_str().unwrap(), "--key-file", "-", img.to_str().unwrap()],
        PASS,
    );
    assert!(ok, "luksDump: {}", String::from_utf8_lossy(&out));
    let k = std::fs::read(&kf).unwrap();
    let _ = std::fs::remove_file(&kf);
    k
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn judge(op: &str, img: &Path, mk: &[u8], c: &Case, poff: u64, file: &Path, start: u64, len: u64) {
    let tool = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/luks_judge.py");
    let st = Command::new("python3")
        .arg("-I")
        .arg(&tool)
        .args([op, img.to_str().unwrap(), &hex(mk), c.cipher, &poff.to_string(), &c.sector.to_string(), "0", file.to_str().unwrap(), &start.to_string(), &len.to_string()])
        .status()
        .unwrap();
    assert!(st.success(), "luks_judge {op}");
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

fn src(img: &Path, rw: bool) -> Box<dyn DiskSource> {
    let p = img.to_str().unwrap();
    Box::new(if rw { FileSource::open_rw(p) } else { FileSource::open(p) }.unwrap())
}

#[test]
fn luks_master_key_matches_libcryptsetup_and_payload_matches_python() {
    if !tools_ok() {
        return;
    }
    for c in CASES {
        let img = format(c.name, c.args, 24);
        let want = dump_key(&img);
        // cryptsetup itself accepts the passphrase without a mapping
        let (ok, _) = crypt(&["open", "--test-passphrase", "--key-file", "-", img.to_str().unwrap()], PASS);
        assert!(ok, "{}: test-passphrase", c.name);

        let h = Header::read(&*src(&img, false), 0).unwrap();
        let mk = h.master_key(&*src(&img, false), 0, PASS).unwrap_or_else(|e| panic!("{}: {e}", c.name)).unwrap_or_default();
        let mk = mk.as_bytes().to_vec();
        assert_eq!(hex(&mk), hex(&want), "{}: master key", c.name);
        assert!(
            h.master_key(&*src(&img, false), 0, b"wrong passphrase").unwrap().is_none(),
            "{}: wrong passphrase accepted",
            c.name
        );

        let poff = h.info().payload_offset;
        // python writes ciphertext, the engine reads it
        let plain = pattern(1 << 20, 7);
        let pf = scratch("plain");
        std::fs::write(&pf, &plain).unwrap();
        judge("enc", &img, &mk, c, poff, &pf, 0, 1 << 20);
        let s = h.open(src(&img, true), 0, &mk).unwrap();
        let mut got = vec![0u8; 1 << 20];
        assert_eq!(s.read_at(0, &mut got).unwrap(), got.len());
        assert!(got == plain, "{}: engine read differs from python's ciphertext", c.name);
        // reads that do not start or end on a sector
        let mut part = vec![0u8; 3001];
        assert_eq!(s.read_at(777, &mut part).unwrap(), 3001);
        assert!(part[..] == plain[777..777 + 3001], "{}: unaligned read", c.name);

        // the engine writes (unaligned, across sectors), python decrypts
        let new = pattern(20_000, 99);
        assert_eq!(s.write_at(1_000_123, &new).unwrap(), new.len());
        s.flush().unwrap();
        let out = scratch("out");
        judge("dec", &img, &mk, c, poff, &out, 0, 1 << 20);
        let dec = std::fs::read(&out).unwrap();
        let mut expect = plain.clone();
        expect[1_000_123..1_000_123 + new.len()].copy_from_slice(&new);
        assert!(dec == expect, "{}: python read differs from the engine's write", c.name);
        // and the header still unlocks
        let (ok, _) = crypt(&["open", "--test-passphrase", "--key-file", "-", img.to_str().unwrap()], PASS);
        assert!(ok, "{}: header damaged by writing", c.name);
        for p in [&img, &pf, &out] {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[test]
fn luks_unlock_api_and_refusals() {
    if !tools_ok() {
        return;
    }
    let img = format("api", CASES[4].args, 16);
    let r = unlock(src(&img, false), 0, b"nope").unwrap();
    assert!(r.is_err(), "wrong passphrase must not open");
    let s = unlock(src(&img, false), 0, PASS).unwrap().ok().unwrap();
    assert_eq!(s.size().unwrap() % 512, 0);
    let b = [0u8; 16];
    assert!(s.write_at(0, &b).is_err(), "a read-only source must not write");
    // not a LUKS container
    let plain = scratch("plain2");
    std::fs::write(&plain, vec![0u8; 8192]).unwrap();
    assert!(Header::read(&*src(&plain, false), 0).is_err());
    // a damaged JSON area of a LUKS2 header: both copies are checksummed
    let mut d = std::fs::read(&img).unwrap();
    d[4096 + 20] ^= 0xff;
    std::fs::write(&img, &d).unwrap();
    let e = Header::read(&*src(&img, false), 0);
    assert!(e.is_ok(), "the secondary header copy must be used: {:?}", e.err());
    d[16384 + 4096 + 20] ^= 0xff;
    std::fs::write(&img, &d).unwrap();
    assert!(Header::read(&*src(&img, false), 0).is_err(), "both copies damaged");
    let _ = std::fs::remove_file(&img);
    let _ = std::fs::remove_file(&plain);
}

#[test]
fn luks_with_ext4_inside_reads_and_writes() {
    if !tools_ok() || !have("mkfs.ext4") || !have("e2fsck") {
        return;
    }
    for (i, c) in [&CASES[0], &CASES[7], &CASES[9]].into_iter().enumerate() {
        let img = format(&format!("ext4-{i}"), c.args, 40);
        let want = dump_key(&img);
        let h = Header::read(&*src(&img, false), 0).unwrap();
        let poff = h.info().payload_offset;
        // a plain ext4 volume with files, encrypted by python into the payload
        let fs_img = scratch("ext4plain");
        let size = (40 << 20) - poff;
        let size = size / 4096 * 4096;
        std::fs::File::create(&fs_img).unwrap().set_len(size).unwrap();
        let dir = scratch("ext4dir");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.bin"), pattern(300_000, 1)).unwrap();
        std::fs::create_dir(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/b.txt"), b"hello luks").unwrap();
        let st = Command::new("mkfs.ext4")
            .args(["-q", "-F", "-d", dir.to_str().unwrap(), fs_img.to_str().unwrap()])
            .status()
            .unwrap();
        assert!(st.success());
        judge("enc", &img, &want, c, poff, &fs_img, 0, size);

        // the engine opens the ext4 volume through the decrypted payload
        let s = h.open(src(&img, true), 0, &want).unwrap();
        let mut fs = Ext4Fs::open(
            Box::new(s),
            0,
            &OpenOptions { allow_dirty: false, writable: true },
        )
        .unwrap();
        assert_eq!(fs.read_file_all("/a.bin", 1 << 30).unwrap(), pattern(300_000, 1));
        assert_eq!(fs.read_file_all("/sub/b.txt", 99).unwrap(), b"hello luks");
        let d = pattern(150_000, 5);
        fs.write_from("/sub/new.bin", d.len() as u64, &mut &d[..]).unwrap();
        drop(fs);

        // python decrypts the payload; e2fsck judges it; the new file is there
        let out = scratch("ext4out");
        judge("dec", &img, &want, c, poff, &out, 0, size);
        let st = Command::new("e2fsck").args(["-fn", out.to_str().unwrap()]).status().unwrap();
        assert!(st.success(), "{}: e2fsck on the decrypted payload", c.name);
        let o = Command::new("debugfs")
            .args(["-R", "cat /sub/new.bin", out.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(o.stdout == d, "{}: file written through LUKS", c.name);
        for p in [&img, &fs_img, &out] {
            let _ = std::fs::remove_file(p);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn luks_in_the_app_asks_for_the_passphrase_and_opens_the_volume_inside() {
    if !tools_ok() || !have("mkfs.ext4") || !have("e2fsck") || !have("debugfs") {
        return;
    }
    let c = &CASES[7];
    let img = format("app", c.args, 40);
    let mk = dump_key(&img);
    let h = Header::read(&*src(&img, false), 0).unwrap();
    let poff = h.info().payload_offset;
    let fs_img = scratch("appplain");
    let size = ((40u64 << 20) - poff) / 4096 * 4096;
    std::fs::File::create(&fs_img).unwrap().set_len(size).unwrap();
    let dir = scratch("appdir");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.bin"), pattern(200_000, 3)).unwrap();
    let st = Command::new("mkfs.ext4")
        .args(["-q", "-F", "-d", dir.to_str().unwrap(), fs_img.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success());
    judge("enc", &img, &mk, c, poff, &fs_img, 0, size);

    let mut app = rawfscore::App::default();
    app.source_path = img.to_string_lossy().into_owned();
    app.write_mode = true;
    app.open_source();
    let locked = app.locked_parts();
    assert_eq!(locked.len(), 1, "a locked container asks for one secret");
    assert_eq!(locked[0].id, "luks");
    assert!(app.unlock_part("luks", "wrong").is_err());
    assert_eq!(app.locked_parts().len(), 1);
    app.unlock_part("luks", std::str::from_utf8(PASS).unwrap()).expect("unlock");
    assert!(app.locked_parts().is_empty());
    assert_eq!(app.target.as_ref().unwrap().kind(), "ext4");
    assert!(app.target.as_ref().unwrap().writable());
    let t = app.target.as_ref().unwrap();
    assert_eq!(t.read_file_all("/a.bin", 1 << 30).unwrap(), pattern(200_000, 3));
    // Closing the volume forgets the master key: opening it again asks.
    assert!(app.holds_keys());
    app.close_target();
    assert!(!app.holds_keys(), "the master key outlived the volume");
    app.open_source();
    assert_eq!(app.locked_parts().len(), 1, "the container must ask for the passphrase again");
    drop(app);
    let _ = std::fs::remove_file(&img);
    let _ = std::fs::remove_file(&fs_img);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The images in fixtures/luks (tools/make_luks_fixtures.sh) open with the
/// engine alone: no cryptsetup, no python.
#[test]
fn luks_fixtures_open_without_any_tool() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/luks");
    let Ok(expect) = std::fs::read_to_string(dir.join("EXPECT")) else {
        assert!(std::env::var_os("RAWFS_REQUIRE_FIXTURES").is_none(), "fixtures/luks missing");
        return;
    };
    let mut n = 0;
    for line in expect.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let gz = dir.join(format!("{}.img.gz", f[0]));
        let img = scratch(f[0]);
        let out = Command::new("gzip").args(["-dc", gz.to_str().unwrap()]).output().unwrap();
        assert!(out.status.success());
        std::fs::write(&img, out.stdout).unwrap();
        assert!(unlock(src(&img, false), 0, b"wrong").unwrap().is_err(), "{}: wrong passphrase", f[0]);
        let s = unlock(src(&img, true), 0, PASS).unwrap().ok().unwrap_or_else(|| panic!("{}", f[0]));
        let mut fs = Ext4Fs::open(Box::new(s), 0, &OpenOptions { allow_dirty: false, writable: true }).unwrap();
        let a = fs.read_file_all("/a.bin", 1 << 30).unwrap();
        let sha = hex(&rawfscore::crypto::hash::digest(rawfscore::crypto::hash::HashAlg::Sha256, &a));
        assert_eq!(sha, f[3], "{}: /a.bin", f[0]);
        assert_eq!(fs.read_file_all("/sub/b.txt", 99).unwrap(), b"hello luks");
        fs.write_from("/new.txt", 5, &mut &b"12345"[..]).unwrap();
        drop(fs);
        let _ = std::fs::remove_file(&img);
        n += 1;
    }
    assert_eq!(n, 5);
}

/// A key file (arbitrary bytes, newlines and zeros included) added with
/// `luksAddKey --key-file` unlocks through the engine and through the app's
/// `keyfile:PATH` secret; cryptsetup gives the master key to compare.
#[test]
fn luks_key_files_unlock_like_cryptsetup() {
    if !tools_ok() {
        return;
    }
    for (name, args) in [
        ("kf1", &["--type", "luks1", "--pbkdf-force-iterations", "1000"][..]),
        ("kf2", &["--type", "luks2", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"][..]),
    ] {
        let img = format(name, args, 24);
        let mut key = pattern(3000, 9);
        key.extend_from_slice(b"\n\0\r\nend\n");
        let kfile = scratch(&format!("{name}-keyfile"));
        std::fs::write(&kfile, &key).unwrap();
        let (ok, out) = crypt(
            &["luksAddKey", "--batch-mode", "--key-file", "-", img.to_str().unwrap(), kfile.to_str().unwrap()],
            PASS,
        );
        assert!(ok, "{name}: luksAddKey: {}", String::from_utf8_lossy(&out));
        // The master key as cryptsetup finds it through the key file.
        let mkf = scratch(&format!("{name}-mk"));
        let st = Command::new("cryptsetup")
            .args(["luksDump", "--dump-volume-key", "--volume-key-file", mkf.to_str().unwrap(), "--key-file", kfile.to_str().unwrap(), img.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(st.status.success(), "{name}: {}", String::from_utf8_lossy(&st.stderr));
        let want = std::fs::read(&mkf).unwrap();
        let h = Header::read(&*src(&img, false), 0).unwrap();
        let got = h.master_key(&*src(&img, false), 0, &key).unwrap().expect("key file accepted");
        let got = got.as_bytes().to_vec();
        assert_eq!(hex(&got), hex(&want), "{name}: master key through the key file");
        // The key file without the trailing bytes is another secret.
        assert!(h.master_key(&*src(&img, false), 0, &key[..key.len() - 1]).unwrap().is_none());
        // The app.
        let mut app = rawfscore::App::default();
        app.source_path = img.to_string_lossy().into_owned();
        app.open_source();
        assert_eq!(app.locked_parts().len(), 1, "{name}");
        assert!(app.unlock_part("luks", "keyfile:/nonexistent/key").is_err());
        assert_eq!(app.locked_parts().len(), 1);
        // The payload has no file system: the key still opens the container.
        if let Err(e) = app.unlock_part("luks", &format!("keyfile:{}", kfile.display())) {
            assert!(!e.to_string().contains("wrong passphrase"), "{name}: {e}");
        }
        for f in [&img, &kfile, &mkf] {
            let _ = std::fs::remove_file(f);
        }
    }
}

/// The cryptsetup default cost: Argon2id with 1 GiB of memory (here 4
/// iterations, 4 lanes). The engine derives the same master key as libcryptsetup
/// and does it in a time a person waits for.
#[test]
fn luks_argon2id_with_one_gib_of_memory_matches_libcryptsetup() {
    if !tools_ok() {
        return;
    }
    let img = format(
        "argon-1g",
        &["--type", "luks2", "--pbkdf", "argon2id", "--pbkdf-memory", "1048576", "--pbkdf-force-iterations", "4", "--pbkdf-parallel", "4"],
        24,
    );
    let want = dump_key(&img);
    let h = Header::read(&*src(&img, false), 0).unwrap();
    let t = std::time::Instant::now();
    let mk = h.master_key(&*src(&img, false), 0, PASS).unwrap().unwrap_or_default();
    let mk = mk.as_bytes().to_vec();
    let took = t.elapsed();
    eprintln!("argon2id 1 GiB: {took:?}");
    assert_eq!(hex(&mk), hex(&want), "master key");
    assert!(took.as_secs() < 60, "too slow: {took:?}");
    let t = std::time::Instant::now();
    assert!(h.master_key(&*src(&img, false), 0, b"wrong passphrase").unwrap().is_none());
    eprintln!("wrong passphrase: {:?}", t.elapsed());
    let _ = std::fs::remove_file(&img);
}

/// A LUKS container inside a partition of a GPT disk: the volume list shows
/// it, one partition on the disk opens it by itself, and with a second
/// (plain) Linux partition the chosen one opens. The key is dropped when the
/// volume closes.
#[test]
fn luks_in_a_partition_is_opened_through_the_volume_list() {
    if !tools_ok() || !have("mkfs.ext4") {
        return;
    }
    let c = &CASES[7];
    let cont = format("part", c.args, 40);
    let mk = dump_key(&cont);
    let h = Header::read(&*src(&cont, false), 0).unwrap();
    let poff = h.info().payload_offset;
    let fs_img = scratch("partplain");
    let size = ((40u64 << 20) - poff) / 4096 * 4096;
    std::fs::File::create(&fs_img).unwrap().set_len(size).unwrap();
    let dir = scratch("partdir");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("p.bin"), pattern(150_000, 5)).unwrap();
    assert!(Command::new("mkfs.ext4")
        .args(["-q", "-F", "-d", dir.to_str().unwrap(), fs_img.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    judge("enc", &cont, &mk, c, poff, &fs_img, 0, size);

    // disk = 1 MiB gap + container (40 MiB) + 1 MiB gap, optionally a plain
    // ext4 partition after it
    for second in [false, true] {
        let disk = scratch(if second { "disk2" } else { "disk1" });
        let extra: u64 = if second { 20 << 20 } else { 0 };
        let total = (1 << 20) + (40 << 20) + (1 << 20) + extra;
        let f = std::fs::File::create(&disk).unwrap();
        f.set_len(total).unwrap();
        drop(f);
        let cb = std::fs::read(&cont).unwrap();
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = std::fs::OpenOptions::new().write(true).open(&disk).unwrap();
            f.seek(SeekFrom::Start(1 << 20)).unwrap();
            f.write_all(&cb).unwrap();
        }
        // primary GPT written by python (zlib CRCs): one Linux partition
        // for the container, optionally a second one
        let mut parts = vec![(2048u64, 2048 + 81920 - 1)];
        if second {
            parts.push((84000, 84000 + 40000 - 1));
        }
        let script = r#"
import sys, struct, zlib, uuid
path = sys.argv[1]; parts = [tuple(map(int, a.split(','))) for a in sys.argv[2:]]
f = open(path, 'r+b'); f.seek(0, 2); total = f.tell() // 512
linux = uuid.UUID('0FC63DAF-8483-4772-8E79-3D69D8477DE4').bytes_le
ents = b''
for i, (a, b) in enumerate(parts):
    ents += linux + uuid.UUID(int=0x1000 + i).bytes_le + struct.pack('<QQQ', a, b, 0) + 'p'.encode('utf-16le').ljust(72, b'\0')
ents = ents.ljust(128 * 128, b'\0')
h = bytearray(92)
h[0:8] = b'EFI PART'; struct.pack_into('<IIIIQQQQ', h, 8, 0x10000, 92, 0, 0, 1, total - 1, 34, total - 34)
h[56:72] = uuid.UUID(int=77).bytes_le
struct.pack_into('<QIII', h, 72, 2, 128, 128, zlib.crc32(ents))
struct.pack_into('<I', h, 16, zlib.crc32(bytes(h)))
mbr = bytearray(512); mbr[446:462] = bytes([0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF]) + struct.pack('<II', 1, min(total - 1, 0xFFFFFFFF)); mbr[510:512] = b'\x55\xaa'
f.seek(0); f.write(mbr); f.seek(512); f.write(bytes(h).ljust(512, b'\0')); f.seek(1024); f.write(ents)
"#;
        let mut args: Vec<String> = vec!["-c".into(), script.into(), disk.to_string_lossy().into_owned()];
        args.extend(parts.iter().map(|(a, b)| format!("{a},{b}")));
        assert!(Command::new("python3").args(&args).status().unwrap().success(), "gpt");
        if second {
            // a real ext4 on the second partition
            let mut f = std::fs::OpenOptions::new().write(true).open(&disk).unwrap();
            use std::io::{Seek, SeekFrom};
            f.seek(SeekFrom::Start(84000 * 512)).unwrap();
            let e = scratch("part2");
            std::fs::File::create(&e).unwrap().set_len(40000 * 512).unwrap();
            assert!(Command::new("mkfs.ext4").args(["-q", "-F", e.to_str().unwrap()]).status().unwrap().success());
            f.write_all(&std::fs::read(&e).unwrap()).unwrap();
            let _ = std::fs::remove_file(&e);
        }

        let mut app = rawfscore::App::default();
        app.source_path = disk.to_string_lossy().into_owned();
        app.write_mode = true;
        if second {
            // two Linux partitions: the list is shown and nothing opens yet
            app.open_source();
            assert!(app.parts.len() >= 2, "{}", app.parts.len());
            assert!(app.parts.iter().any(|p| p.fs_guess.as_deref() == Some("luks")), "{:?}", app.parts.iter().map(|p| p.fs_guess.clone()).collect::<Vec<_>>());
            assert!(app.target.is_none());
            app.partition = 1;
        }
        app.open_source();
        let locked = app.locked_parts();
        assert_eq!(locked.len(), 1, "second={second}: the container in the partition asks for a secret");
        assert!(app.unlock_part("luks", "wrong").is_err());
        app.unlock_part("luks", std::str::from_utf8(PASS).unwrap()).expect("unlock");
        let t = app.target.as_ref().unwrap();
        assert_eq!(t.kind(), "ext4");
        assert!(t.writable());
        assert_eq!(t.read_file_all("/p.bin", 1 << 30).unwrap(), pattern(150_000, 5));
        assert!(app.holds_keys());
        app.close_target();
        assert!(!app.holds_keys(), "the master key outlived the volume");
        drop(app);
        let _ = std::fs::remove_file(&disk);
    }
    let _ = std::fs::remove_file(&cont);
    let _ = std::fs::remove_file(&fs_img);
    let _ = std::fs::remove_dir_all(&dir);
}
