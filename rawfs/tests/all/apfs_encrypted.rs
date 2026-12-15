//! Encrypted APFS volumes, read only. A volume made by mkapfs is turned into
//! an encrypted one the way macOS lays it out (volume flag, container and
//! volume keybags encrypted with the UUIDs, KEK wrapped by a PBKDF2 key of
//! the passphrase, VEK wrapped by the KEK, file data encrypted with
//! AES-128-XTS, one 512 byte unit at a time, tweak = crypto id of the extent
//! times eight plus the unit), then read through the unlock interface. A
//! macOS made encrypted image (`tools/macos-sample/make_encrypted.sh`) is
//! read too when it is in fixtures/apfs-mac/.

use std::path::Path;

use rawfscore::crypto::hash::{HashAlg, digest, pbkdf2};
use rawfscore::crypto::{Xts, wrap};
use rawfscore::fs_core::{FileSystem, FsError};
use rawfscore::fs_engine::Engine;

use crate::apfs_common::{Scratch, open_ro, open_rw, sha256};

const BS: usize = 4096;
const PASS: &str = "correct horse battery staple";

fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn fletcher(b: &[u8]) -> u64 {
    const M: u64 = 0xffff_ffff;
    let (mut s1, mut s2) = (0u64, 0u64);
    for w in b[8..].chunks_exact(4) {
        s1 = (s1 + u64::from(u32::from_le_bytes(w.try_into().unwrap()))) % M;
        s2 = (s2 + s1) % M;
    }
    let c1 = M - ((s1 + s2) % M);
    let c2 = M - ((s1 + c1) % M);
    (c2 << 32) | c1
}

fn seal(b: &mut [u8]) {
    let c = fletcher(b);
    b[0..8].copy_from_slice(&c.to_le_bytes());
}

fn tweak(n: u64) -> [u8; 16] {
    let mut t = [0u8; 16];
    t[..8].copy_from_slice(&n.to_le_bytes());
    t
}

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    if body.len() < 0x80 {
        o.push(body.len() as u8);
    } else {
        o.extend([0x82, (body.len() >> 8) as u8, body.len() as u8]);
    }
    o.extend(body);
    o
}

/// A key record of a keybag as macOS writes them.
fn blob(uuid: &[u8; 16], flags: u32, wrapped: &[u8], kek: Option<(u32, &[u8])>) -> Vec<u8> {
    let mut info = flags.to_le_bytes().to_vec();
    info.extend([0u8; 2]);
    let mut inner = der(0x80, &[0]);
    inner.extend(der(0x81, uuid));
    inner.extend(der(0x82, &info));
    inner.extend(der(0x83, wrapped));
    if let Some((iters, salt)) = kek {
        inner.extend(der(0x84, &iters.to_be_bytes()));
        inner.extend(der(0x85, salt));
    }
    let mut body = der(0x80, &[0]);
    body.extend(der(0x81, &[0u8; 32]));
    body.extend(der(0x82, &[0u8; 8]));
    body.extend(der(0xa3, &inner));
    der(0x30, &body)
}

/// One keybag block: object header, locker header, entries; encrypted with
/// the owner's UUID as both XTS keys, units counted from the block number.
fn keybag(kind: &[u8; 4], block: u64, owner: &[u8; 16], entries: &[(&[u8; 16], u16, Vec<u8>)]) -> Vec<u8> {
    let mut b = vec![0u8; BS];
    b[8..16].copy_from_slice(&block.to_le_bytes());
    b[16..24].copy_from_slice(&1u64.to_le_bytes());
    b[24..28].copy_from_slice(&u32::from_be_bytes(*kind).to_le_bytes());
    let mut at = 0x30;
    for (u, tag, data) in entries {
        b[at..at + 16].copy_from_slice(*u);
        b[at + 16..at + 18].copy_from_slice(&tag.to_le_bytes());
        b[at + 18..at + 20].copy_from_slice(&(data.len() as u16).to_le_bytes());
        b[at + 24..at + 24 + data.len()].copy_from_slice(data);
        at += (data.len() + 24 + 15) & !15;
    }
    b[0x20..0x22].copy_from_slice(&2u16.to_le_bytes());
    b[0x22..0x24].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    b[0x24..0x28].copy_from_slice(&((at - 0x20) as u32).to_le_bytes());
    seal(&mut b);
    let mut key = owner.to_vec();
    key.extend(owner);
    let x = Xts::new(&key).unwrap();
    for (i, unit) in b.chunks_mut(512).enumerate() {
        x.encrypt(&tweak(block * 8 + i as u64), unit).unwrap();
    }
    b
}

fn secret_data() -> Vec<u8> {
    (0..20000u32).map(|i| ((i * 31 + 7) % 251) as u8 | 1).collect()
}

/// Turns the container at `path` (one volume, a file "/secret.bin" written
/// by the engine) into an encrypted one. Returns false when the layout is
/// not the one expected (the test is then skipped).
fn encrypt_image(path: &Path, short: bool) -> bool {
    let dump = {
        let fs = open_ro(path);
        fs.debug_dump()
    };
    // the extent record of the only file: length, physical block, crypto id
    let Some(val) = dump
        .lines()
        .filter(|l| l.trim_start().starts_with("t8 "))
        .filter_map(|l| l.split("v=").nth(1))
        .map(|h| {
            (0..h.len() / 2)
                .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        })
        .find(|v| v.len() == 24 && le64(v, 8) != 0)
    else {
        return false;
    };
    let (len, phys) = (le64(&val, 0) & 0x00ff_ffff_ffff_ffff, le64(&val, 8));
    let mut img = std::fs::read(path).unwrap();
    if !img.len().is_multiple_of(BS) || le64(&img, 0x24) & 0xffff_ffff != BS as u64 {
        return false;
    }
    let blocks = img.len() / BS;
    let uuid: [u8; 16] = img[0x48..0x58].try_into().unwrap();
    let mut vol = [0u8; 16];

    // the data blocks, encrypted with the volume key; the crypto id of the
    // extent is the number of its first block
    let vek: Vec<u8> = (1..33u8).collect();
    // A 256 bit record holds the whole XTS key; a 128 bit one holds the
    // first half, and the second is derived from it and the volume UUID
    // (below, once the UUID is known).
    let mut xts_key = vek.clone();
    let mut pending = Vec::new();
    for i in 0..blocks {
        let b = &img[i * BS..(i + 1) * BS];
        if fletcher(b) != le64(b, 0) {
            continue;
        }
        if &b[32..36] == b"APSB" {
            vol.copy_from_slice(&b[0xf0..0x100]);
            pending.push((i, 1u8));
        } else if &b[32..36] == b"NXSB" {
            pending.push((i, 2u8));
        } else if b.windows(24).any(|w| w == &val[..]) {
            pending.push((i, 3u8));
        }
    }
    if vol == [0u8; 16] || blocks < 64 {
        return false;
    }
    if short {
        let mut seed = vek[..16].to_vec();
        seed.extend(vol);
        let h = digest(HashAlg::Sha256, &seed);
        xts_key = vek[..16].to_vec();
        xts_key.extend(&h[..16]);
    }
    let xts = Xts::new(&xts_key).unwrap();
    // keybag blocks at the very end of the container, which must be unused
    let (cb, vb) = (blocks as u64 - 3, blocks as u64 - 2);
    for b in [cb, vb] {
        if img[b as usize * BS..(b as usize + 1) * BS].iter().any(|x| *x != 0) {
            return false;
        }
    }
    for (i, what) in pending {
        let b = &mut img[i * BS..(i + 1) * BS];
        match what {
            1 => {
                let f = le64(b, 0x108) & !1;
                b[0x108..0x110].copy_from_slice(&f.to_le_bytes());
            }
            2 => {
                b[0x510..0x518].copy_from_slice(&cb.to_le_bytes());
                b[0x518..0x520].copy_from_slice(&1u64.to_le_bytes());
            }
            _ => {
                let at = b.windows(24).position(|w| w == &val[..]).unwrap();
                b[at + 16..at + 24].copy_from_slice(&phys.to_le_bytes());
            }
        }
        seal(b);
    }
    for u in 0..(len as usize).div_ceil(512) {
        let at = phys as usize * BS + u * 512;
        xts.encrypt(&tweak(phys * 8 + u as u64), &mut img[at..at + 512]).unwrap();
    }

    // keybags: KEK from the passphrase, VEK wrapped by it
    let user = [0x55u8; 16];
    let salt = [9u8; 16];
    let iters = 2000u32;
    let dk = pbkdf2(HashAlg::Sha256, PASS.as_bytes(), &salt, iters, 32);
    let kek: Vec<u8> = (200..232u8).collect();
    let (kek_use, vek_use) = if short { (&kek[..16], &vek[..16]) } else { (&kek[..], &vek[..]) };
    let wrapped_kek = wrap::wrap(&dk[..kek_use.len()], kek_use).unwrap();
    let wrapped_vek = wrap::wrap(kek_use, vek_use).unwrap();
    let flags = if short { 2 } else { 0 };
    let kek_blob = blob(&user, flags, &wrapped_kek, Some((iters, &salt)));
    let vek_blob = blob(&vol, flags, &wrapped_vek, None);
    let mut prange = vb.to_le_bytes().to_vec();
    prange.extend(1u64.to_le_bytes());
    let c = keybag(b"keys", cb, &uuid, &[(&vol, 2, vek_blob), (&vol, 3, prange)]);
    let v = keybag(b"recs", vb, &vol, &[(&user, 3, kek_blob), (&vol, 4, b"four words".to_vec())]);
    img[cb as usize * BS..(cb as usize + 1) * BS].copy_from_slice(&c);
    img[vb as usize * BS..(vb as usize + 1) * BS].copy_from_slice(&v);
    std::fs::write(path, img).unwrap();
    true
}

fn made(name: &str, short: bool) -> Option<Scratch> {
    let img = Scratch::new(name, 64, &[])?;
    {
        let mut fs = open_rw(img.path());
        let d = secret_data();
        fs.write_from("/secret.bin", d.len() as u64, &mut &d[..]).unwrap();
    }
    if !encrypt_image(img.path(), short) {
        eprintln!("skipped: the layout mkapfs made is not the one this test turns into an encrypted volume");
        return None;
    }
    Some(img)
}

fn check(short: bool, tag: &str) {
    let Some(img) = made(&format!("apfs-enc-{tag}"), short) else { return };
    let mut fs = open_ro(img.path());
    // locked: listed in the key window, reads are refused
    let parts = fs.locked();
    assert_eq!(parts.len(), 1, "one locked volume");
    assert!(parts[0].id.starts_with("apfs:"));
    assert!(parts[0].label.contains("four words"), "the hint is shown: {}", parts[0].label);
    assert!(matches!(fs.read_file_all("/secret.bin", 1 << 20), Err(FsError::Unsupported(_))));
    assert!(fs.info().features.iter().any(|f| f.contains("encrypted (locked)")));
    // wrong secrets change nothing
    for bad in ["", "wrong", "correct horse battery stapl"] {
        assert!(matches!(fs.unlock(&parts[0].id, bad), Err(FsError::WriteRefused(_))));
        assert_eq!(fs.locked().len(), 1);
    }
    assert!(fs.unlock("apfs:zz", PASS).is_err());
    // the passphrase unlocks it, for the volume and for the chosen user
    fs.unlock(&parts[0].id, PASS).unwrap();
    assert!(fs.locked().is_empty());
    assert!(fs.info().features.iter().any(|f| f.contains("encrypted (unlocked, read only)")));
    let got = fs.read_file_all("/secret.bin", 1 << 20).unwrap();
    assert_eq!(sha256(&got), sha256(&secret_data()));
    // a read that starts and ends inside a 512 byte unit
    let mut part = [0u8; 700];
    assert_eq!(fs.read_file("/secret.bin", 1000, &mut part).unwrap(), 700);
    assert_eq!(&part[..], &secret_data()[1000..1700]);
    drop(fs);
    // writes stay refused, with the reason
    let src = rawfscore::disk::FileSource::open_rw(img.path().to_str().unwrap()).unwrap();
    let mut fs = rawfscore::fs_apfs::ApfsFs::open(Box::new(src), 0, true).unwrap();
    assert!(!fs.writable());
    let part = fs.locked().remove(0);
    let user_part = format!("{}:{}", part.id, "55".repeat(16));
    fs.unlock(&user_part, PASS).unwrap();
    let e = fs.write_from("/new", 1, &mut &b"x"[..]).unwrap_err();
    match e {
        FsError::WriteRefused(m) => assert!(m.contains("encrypted"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert!(fs.make_dir("/d").is_err());
    assert!(fs.delete("/secret.bin", false).is_err());
    assert_eq!(sha256(&fs.read_file_all("/secret.bin", 1 << 20).unwrap()), sha256(&secret_data()));
}

#[test]
fn apfs_encrypted_volume_unlocks_and_reads() {
    check(false, "256");
}

#[test]
fn apfs_encrypted_volume_with_a_128_bit_key_record() {
    check(true, "128");
}

/// An image macOS made with `diskutil apfs encryptVolume` (passphrase
/// `rawfs-test-1`), when the fixture is there.
#[test]
fn apfs_macos_encrypted_image_reads() {
    let gz = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/apfs-mac/macos-encrypted.bin.gz");
    if !gz.exists() {
        eprintln!("skipping: {} missing", gz.display());
        crate::strict::missing("apfs-mac/macos-encrypted.bin.gz");
        return;
    }
    let dir = std::env::temp_dir().join("rawfs-apfs-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(format!("macos-enc-{}.img", std::process::id()));
    assert!(
        std::process::Command::new("sh")
            .args(["-c", &format!("gunzip -c '{}' > '{}'", gz.display(), p.display())])
            .status()
            .unwrap()
            .success()
    );
    // `hdiutil convert -format UDTO` writes the whole disk: protective MBR,
    // GPT, then the APFS partition; its first LBA is in the first GPT entry
    // (LBA 2, start LBA at +32).
    let raw = std::fs::read(&p).unwrap();
    let part_off = if raw.len() > 1056 && &raw[512..520] == b"EFI PART" { le64(&raw, 1024 + 32) * 512 } else { 0 };
    drop(raw);
    let src = rawfscore::disk::FileSource::open(p.to_str().unwrap()).expect("open image");
    let mut fs = rawfscore::fs_apfs::ApfsFs::open(Box::new(src), part_off, false).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    let parts = fs.locked();
    assert!(!parts.is_empty(), "the volume is locked");
    assert!(fs.unlock(&parts[0].id, "wrong passphrase").is_err());
    fs.unlock(&parts[0].id, "rawfs-test-1").unwrap();
    let names: Vec<String> = fs.list("/").unwrap().into_iter().map(|e| e.name).collect();
    assert!(names.iter().any(|n| n == "secret.txt"), "{names:?}");
    let t = fs.read_file_all("/secret.txt", 1 << 20).unwrap();
    assert_eq!(String::from_utf8_lossy(&t).trim(), "rawfs encrypted sample");
    drop(fs);
    let _ = std::fs::remove_file(&p);
}

/// A volume with the sealed flag (and no integrity metadata or file extent
/// tree, so its records are the ordinary ones) is recognised, read, and
/// never written.
#[test]
fn apfs_sealed_volume_is_read_only() {
    let Some(img) = Scratch::new("apfs-sealed", 64, &[]) else { return };
    {
        let mut fs = open_rw(img.path());
        let d = secret_data();
        fs.write_from("/system.bin", d.len() as u64, &mut &d[..]).unwrap();
    }
    let mut raw = std::fs::read(img.path()).unwrap();
    let mut patched = 0;
    for b in raw.chunks_mut(BS) {
        if b.len() == BS && &b[32..36] == b"APSB" && fletcher(b) == le64(b, 0) {
            let f = le64(b, 0x38) | 0x20;
            b[0x38..0x40].copy_from_slice(&f.to_le_bytes());
            seal(b);
            patched += 1;
        }
    }
    assert!(patched > 0);
    std::fs::write(img.path(), raw).unwrap();
    {
        let fs = open_ro(img.path());
        assert!(fs.info().features.iter().any(|f| f.contains("sealed")));
        assert!(fs.locked().is_empty());
        assert_eq!(sha256(&fs.read_file_all("/system.bin", 1 << 20).unwrap()), sha256(&secret_data()));
    }
    let src = rawfscore::disk::FileSource::open_rw(img.path().to_str().unwrap()).unwrap();
    let mut fs = rawfscore::fs_apfs::ApfsFs::open(Box::new(src), 0, true).unwrap();
    assert!(!fs.writable());
    match fs.make_dir("/d").unwrap_err() {
        FsError::WriteRefused(m) => assert!(m.contains("sealed"), "{m}"),
        other => panic!("{other:?}"),
    }
}
