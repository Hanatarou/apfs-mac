//! Known-answer tests of the crypto module (FIPS-197, RFC 2202/4231/5869/
//! 6070/3394/3610, NIST GCM, IEEE 1619, RFC 3962) plus round trips.

use rawfscore::crypto::aead::*;
use rawfscore::crypto::hash::*;
use rawfscore::crypto::wrap;
use rawfscore::crypto::*;

pub fn h(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn seq(n: usize) -> Vec<u8> {
    (0..n as u8).collect()
}

#[test]
fn crypto_aes_fips197() {
    let pt: [u8; 16] = h("00112233445566778899aabbccddeeff").try_into().unwrap();
    for (klen, ct) in [
        (16, "69c4e0d86a7b0430d8cdb78070b4c55a"),
        (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
        (32, "8ea2b7ca516745bfeafc49904b496089"),
    ] {
        let a = Aes::new(&seq(klen)).unwrap();
        let mut b = pt;
        a.encrypt_block(&mut b);
        assert_eq!(b.to_vec(), h(ct), "encrypt {klen}");
        a.decrypt_block(&mut b);
        assert_eq!(b, pt, "decrypt {klen}");
    }
    assert_eq!(Aes::new(&[0; 15]).err(), Some(CryptoError::KeyLength));
}

#[test]
fn crypto_sha1_hmac_hkdf_pbkdf2() {
    assert_eq!(
        digest(HashAlg::Sha1, b"abc"),
        h("a9993e364706816aba3e25717850c26c9cd0d89d")
    );
    // Longer than a block and across update boundaries.
    let big = vec![b'a'; 1_000_000];
    assert_eq!(
        digest(HashAlg::Sha1, &big),
        h("34aa973cd4c4daa4f61eeb2bdbad27316534016f")
    );
    let mut s = Sha1::new();
    for c in big.chunks(777) {
        s.update(c);
    }
    assert_eq!(
        s.finalize().to_vec(),
        h("34aa973cd4c4daa4f61eeb2bdbad27316534016f")
    );
    let k = vec![0x0bu8; 20];
    assert_eq!(
        hmac(HashAlg::Sha1, &k, b"Hi There"),
        h("b617318655057264e28bc0b6fb378c8ef146be00")
    );
    assert_eq!(
        hmac(HashAlg::Sha256, &k, b"Hi There"),
        h("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );
    assert_eq!(
        hmac(HashAlg::Sha512, &k, b"Hi There"),
        h(
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        )
    );
    // Key longer than the block (RFC 4231 case 6).
    assert_eq!(
        hmac(
            HashAlg::Sha256,
            &[0xaau8; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        ),
        h("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    );
    // HKDF RFC 5869 case 1.
    let okm = hkdf(
        HashAlg::Sha256,
        &seq(13),
        &[0x0bu8; 22],
        &h("f0f1f2f3f4f5f6f7f8f9"),
        42,
    );
    assert_eq!(
        okm,
        h("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
    // PBKDF2 RFC 6070 and RFC 7914 sample.
    assert_eq!(
        pbkdf2(HashAlg::Sha1, b"password", b"salt", 1, 20),
        h("0c60c80f961f0e71f3a9b524af6012062fe037a6")
    );
    assert_eq!(
        pbkdf2(HashAlg::Sha1, b"password", b"salt", 2, 20),
        h("ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957")
    );
    assert_eq!(
        pbkdf2(HashAlg::Sha1, b"password", b"salt", 4096, 20),
        h("4b007901b765489abead49d926f721d065a429c1")
    );
    assert_eq!(
        pbkdf2(
            HashAlg::Sha1,
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            25
        ),
        h("3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038")
    );
    assert_eq!(
        pbkdf2(HashAlg::Sha256, b"password", b"salt", 1, 32),
        h("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
    );
    assert_eq!(
        pbkdf2(HashAlg::Sha256, b"password", b"salt", 4096, 32),
        h("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
    );
}

#[test]
fn crypto_key_wrap_rfc3394() {
    let w = wrap::wrap(&seq(16), &h("00112233445566778899AABBCCDDEEFF")).unwrap();
    assert_eq!(w, h("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5"));
    assert_eq!(
        wrap::unwrap(&seq(16), &w).unwrap(),
        h("00112233445566778899AABBCCDDEEFF")
    );
    let k = h("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");
    let w = wrap::wrap(&seq(32), &k).unwrap();
    assert_eq!(
        w,
        h("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21")
    );
    assert_eq!(wrap::unwrap(&seq(32), &w).unwrap(), k);
    // Wrong KEK and damaged data are detected.
    let mut bad = seq(32);
    bad[0] ^= 1;
    assert_eq!(wrap::unwrap(&bad, &w).err(), Some(CryptoError::BadTag));
    let mut d = w.clone();
    d[9] ^= 1;
    assert_eq!(wrap::unwrap(&seq(32), &d).err(), Some(CryptoError::BadTag));
    assert!(wrap::unwrap(&seq(32), &w[..20]).is_err());
}

const GCM_P: &str = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
const GCM_C: &str = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985";

#[test]
fn crypto_gcm_nist() {
    let z = [0u8; 16];
    let t = gcm_encrypt(&z, &[0; 12], &[], &mut []).unwrap();
    assert_eq!(t.to_vec(), h("58e2fccefa7e3061367f1d57a4e7455a"));
    let mut d = [0u8; 16];
    let t = gcm_encrypt(&z, &[0; 12], &[], &mut d).unwrap();
    assert_eq!(d.to_vec(), h("0388dace60b6a392f328c2b971b2fe78"));
    assert_eq!(t.to_vec(), h("ab6e47d42cec13bdf53a67b21257bddf"));
    let key = h("feffe9928665731c6d6a8f9467308308");
    let iv = h("cafebabefacedbaddecaf888");
    let mut p = h(GCM_P);
    let t = gcm_encrypt(&key, &iv, &[], &mut p).unwrap();
    assert_eq!(p, h(GCM_C));
    assert_eq!(t.to_vec(), h("4d5c2af327cd64a62cf35abd2ba6fab4"));
    gcm_decrypt(&key, &iv, &[], &mut p, &t).unwrap();
    assert_eq!(p, h(GCM_P));
    // Test case 4: 60 bytes with AAD.
    let aad = h("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let mut p = h(GCM_P)[..60].to_vec();
    let t = gcm_encrypt(&key, &iv, &aad, &mut p).unwrap();
    assert_eq!(p, h(GCM_C)[..60].to_vec());
    assert_eq!(t.to_vec(), h("5bc94fbc3221a5db94fae95ae7121a47"));
    // Test case 5: 8-byte IV; case 6: 60-byte IV (GHASH-derived J0).
    let mut p = h(GCM_P)[..60].to_vec();
    let t = gcm_encrypt(&key, &h("cafebabefacedbad"), &aad, &mut p).unwrap();
    assert_eq!(
        p,
        h(
            "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c742373806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598"
        )
    );
    assert_eq!(t.to_vec(), h("3612d2e79e3b0785561be14aaca2fccb"));
    // Arbitrary IV lengths (GHASH-derived J0) must round-trip.
    let long = vec![7u8; 60];
    let mut q = h(GCM_P)[..60].to_vec();
    let t = gcm_encrypt(&key, &long, &aad, &mut q).unwrap();
    gcm_decrypt(&key, &long, &aad, &mut q, &t).unwrap();
    assert_eq!(q, h(GCM_P)[..60].to_vec());
    // A wrong tag, key, IV or AAD leaves the data untouched.
    let mut c = h(GCM_C);
    let before = c.clone();
    let mut bad = h("4d5c2af327cd64a62cf35abd2ba6fab4");
    bad[0] ^= 1;
    assert_eq!(
        gcm_decrypt(&key, &iv, &[], &mut c, &bad).err(),
        Some(CryptoError::BadTag)
    );
    assert_eq!(c, before);
    assert!(
        gcm_decrypt(
            &key,
            &iv,
            b"x",
            &mut c,
            &h("4d5c2af327cd64a62cf35abd2ba6fab4")
        )
        .is_err()
    );
}

#[test]
fn crypto_ccm_rfc3610() {
    let key = h("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF");
    let nonce = h("00000003020100A0A1A2A3A4A5");
    let aad = h("0001020304050607");
    let pt = h("08090A0B0C0D0E0F101112131415161718191A1B1C1D1E");
    let mut d = pt.clone();
    let tag = ccm_encrypt(&key, &nonce, &aad, &mut d, 8).unwrap();
    assert_eq!(d, h("588C979A61C663D2F066D0C2C0F989806D5F6B61DAC384"));
    assert_eq!(tag, h("17E8D12CFDF926E0"));
    ccm_decrypt(&key, &nonce, &aad, &mut d, &tag).unwrap();
    assert_eq!(d, pt);
    // Bad tag restores the ciphertext.
    let mut c = h("588C979A61C663D2F066D0C2C0F989806D5F6B61DAC384");
    let mut bad = tag.clone();
    bad[7] ^= 0x80;
    assert_eq!(
        ccm_decrypt(&key, &nonce, &aad, &mut c, &bad).err(),
        Some(CryptoError::BadTag)
    );
    assert_eq!(c, h("588C979A61C663D2F066D0C2C0F989806D5F6B61DAC384"));
    // 12-byte nonce / 16-byte tag, as ZFS uses it, with no AAD, several sizes.
    for n in [0usize, 1, 15, 16, 17, 4096] {
        let k = [9u8; 32];
        let nn = [3u8; 12];
        let src: Vec<u8> = (0..n).map(|i| (i * 7) as u8).collect();
        let mut x = src.clone();
        let t = ccm_encrypt(&k, &nn, &[], &mut x, 16).unwrap();
        if n > 0 {
            assert_ne!(x, src);
        }
        ccm_decrypt(&k, &nn, &[], &mut x, &t).unwrap();
        assert_eq!(x, src);
    }
}

#[test]
fn crypto_xts_ieee1619() {
    let x = Xts::new(&[0u8; 32]).unwrap();
    let mut d = [0u8; 32];
    x.encrypt(&tweak_from_u64(0), &mut d).unwrap();
    assert_eq!(
        d.to_vec(),
        h("917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e")
    );
    x.decrypt(&tweak_from_u64(0), &mut d).unwrap();
    assert_eq!(d, [0u8; 32]);
    let mut key = vec![0x11u8; 16];
    key.extend(vec![0x22u8; 16]);
    let x = Xts::new(&key).unwrap();
    let mut d = [0x44u8; 32];
    x.encrypt(&tweak_from_u64(0x3333333333), &mut d).unwrap();
    assert_eq!(
        d.to_vec(),
        h("c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0")
    );
    // 4096-byte unit, 64-byte key: round trip, and the unit number matters.
    let x = Xts::new(&(0..64u8).collect::<Vec<_>>()).unwrap();
    let src: Vec<u8> = (0..4096).map(|i| ((i * 31) >> 3) as u8).collect();
    let mut a = src.clone();
    x.encrypt(&tweak_from_u64(5), &mut a).unwrap();
    let mut b = src.clone();
    x.encrypt(&tweak_from_u64(6), &mut b).unwrap();
    assert_ne!(a, b);
    x.decrypt(&tweak_from_u64(5), &mut a).unwrap();
    assert_eq!(a, src);
    assert!(x.encrypt(&tweak_from_u64(0), &mut [0u8; 17]).is_err());
}

#[test]
fn crypto_cbc_cts() {
    // RFC 3962 appendix B (AES-128, CBC-CS3, zero IV).
    let aes = Aes::new(b"chicken teriyaki").unwrap();
    let msg = b"I would like the General Gau's Chicken, please, and wire me the check.";
    let iv = [0u8; 16];
    let mut d = msg[..17].to_vec();
    cts_encrypt(&aes, &iv, &mut d).unwrap();
    assert_eq!(d, h("c6353568f2bf8cb4d8a580362da7ff7f97"));
    cts_decrypt(&aes, &iv, &mut d).unwrap();
    assert_eq!(d, &msg[..17]);
    let mut d = msg[..31].to_vec();
    cts_encrypt(&aes, &iv, &mut d).unwrap();
    assert_eq!(
        d,
        h("fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5")
    );
    let mut d = msg[..32].to_vec();
    cts_encrypt(&aes, &iv, &mut d).unwrap();
    assert_eq!(
        d,
        h("39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584")
    );
    // Every length round-trips; 16 bytes is plain CBC.
    let k = Aes::new(&[5u8; 32]).unwrap();
    let iv = [7u8; 16];
    for n in 16..130usize {
        let src: Vec<u8> = (0..n).map(|i| (i * 13 + 1) as u8).collect();
        let mut x = src.clone();
        cts_encrypt(&k, &iv, &mut x).unwrap();
        assert_ne!(x, src);
        cts_decrypt(&k, &iv, &mut x).unwrap();
        assert_eq!(x, src, "len {n}");
    }
    assert!(cts_encrypt(&k, &iv, &mut [0u8; 15]).is_err());
    // CBC / ECB round trips.
    let mut x = vec![1u8; 48];
    cbc_encrypt(&k, &iv, &mut x).unwrap();
    cbc_decrypt(&k, &iv, &mut x).unwrap();
    assert_eq!(x, vec![1u8; 48]);
    ecb_encrypt(&k, &mut x).unwrap();
    ecb_decrypt(&k, &mut x).unwrap();
    assert_eq!(x, vec![1u8; 48]);
}

#[test]
fn crypto_secret_and_hex() {
    let s = parse_hex("00:11 22-ff").unwrap();
    assert_eq!(s.as_bytes(), &[0, 0x11, 0x22, 0xff]);
    assert!(parse_hex("abc").is_none());
    assert!(parse_hex("zz").is_none());
    assert!(parse_hex("").is_none());
    assert_eq!(format!("{:?}", s), "Secret(4 bytes)");
    let mut b = [1u8, 2, 3];
    wipe(&mut b);
    assert_eq!(b, [0, 0, 0]);
}
