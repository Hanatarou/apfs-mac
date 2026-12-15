//! ChaCha20, Poly1305 and the ChaCha20-Poly1305 AEAD of RFC 8439 (the
//! `rfc7539(chacha20,poly1305)` of the Linux crypto API, used by LUKS2
//! integrity type `poly1305`), plus AES-CMAC (RFC 4493, LUKS2 integrity type
//! `cmac(aes)`).

use super::{Aes, CryptoError, wipe};

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// The ChaCha20 block function (RFC 8439 section 2.3).
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    for i in 0..8 {
        s[4 + i] = le32(key, i * 4);
    }
    s[12] = counter;
    for i in 0..3 {
        s[13 + i] = le32(nonce, i * 4);
    }
    let init = s;
    for _ in 0..10 {
        qr(&mut s, 0, 4, 8, 12);
        qr(&mut s, 1, 5, 9, 13);
        qr(&mut s, 2, 6, 10, 14);
        qr(&mut s, 3, 7, 11, 15);
        qr(&mut s, 0, 5, 10, 15);
        qr(&mut s, 1, 6, 11, 12);
        qr(&mut s, 2, 7, 8, 13);
        qr(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
    }
    out
}

/// ChaCha20 over `data` in place, the first block with `counter`.
pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut ctr = counter;
    for ch in data.chunks_mut(64) {
        let mut ks = chacha20_block(key, ctr, nonce);
        for (d, k) in ch.iter_mut().zip(ks.iter()) {
            *d ^= *k;
        }
        wipe(&mut ks);
        ctr = ctr.wrapping_add(1);
    }
}

/// Poly1305 (RFC 8439 section 2.5) of `msg` with the 32-byte one-time key.
pub fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    const M: u32 = 0x3ff_ffff;
    let r0 = le32(key, 0) & 0x3ff_ffff;
    let r1 = (le32(key, 3) >> 2) & 0x3ff_ff03;
    let r2 = (le32(key, 6) >> 4) & 0x3ff_c0ff;
    let r3 = (le32(key, 9) >> 6) & 0x3f0_3fff;
    let r4 = (le32(key, 12) >> 8) & 0x00f_ffff;
    let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u32, 0u32, 0u32, 0u32, 0u32);
    for ch in msg.chunks(16) {
        let mut b = [0u8; 20];
        b[..ch.len()].copy_from_slice(ch);
        let hibit = if ch.len() == 16 {
            1u32 << 24
        } else {
            b[ch.len()] = 1;
            0
        };
        h0 = h0.wrapping_add(le32(&b, 0) & M);
        h1 = h1.wrapping_add((le32(&b, 3) >> 2) & M);
        h2 = h2.wrapping_add((le32(&b, 6) >> 4) & M);
        h3 = h3.wrapping_add((le32(&b, 9) >> 6) & M);
        h4 = h4.wrapping_add((le32(&b, 12) >> 8) | hibit);
        let m = |a: u32, b: u32| a as u64 * b as u64;
        let d0 = m(h0, r0) + m(h1, s4) + m(h2, s3) + m(h3, s2) + m(h4, s1);
        let mut d1 = m(h0, r1) + m(h1, r0) + m(h2, s4) + m(h3, s3) + m(h4, s2);
        let mut d2 = m(h0, r2) + m(h1, r1) + m(h2, r0) + m(h3, s4) + m(h4, s3);
        let mut d3 = m(h0, r3) + m(h1, r2) + m(h2, r1) + m(h3, r0) + m(h4, s4);
        let mut d4 = m(h0, r4) + m(h1, r3) + m(h2, r2) + m(h3, r1) + m(h4, r0);
        let mut c = (d0 >> 26) as u32;
        h0 = d0 as u32 & M;
        d1 += c as u64;
        c = (d1 >> 26) as u32;
        h1 = d1 as u32 & M;
        d2 += c as u64;
        c = (d2 >> 26) as u32;
        h2 = d2 as u32 & M;
        d3 += c as u64;
        c = (d3 >> 26) as u32;
        h3 = d3 as u32 & M;
        d4 += c as u64;
        c = (d4 >> 26) as u32;
        h4 = d4 as u32 & M;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= M;
        h1 += c;
    }
    // full carry
    let mut c = h1 >> 26;
    h1 &= M;
    h2 += c;
    c = h2 >> 26;
    h2 &= M;
    h3 += c;
    c = h3 >> 26;
    h3 &= M;
    h4 += c;
    c = h4 >> 26;
    h4 &= M;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= M;
    h1 += c;
    // h - p
    let mut g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= M;
    let mut g1 = h1 + c;
    c = g1 >> 26;
    g1 &= M;
    let mut g2 = h2 + c;
    c = g2 >> 26;
    g2 &= M;
    let mut g3 = h3 + c;
    c = g3 >> 26;
    g3 &= M;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);
    let mask = (g4 >> 31).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    let g4 = g4 & mask;
    let nm = !mask;
    h0 = (h0 & nm) | g0;
    h1 = (h1 & nm) | g1;
    h2 = (h2 & nm) | g2;
    h3 = (h3 & nm) | g3;
    h4 = (h4 & nm) | g4;
    // to 128 bits and add the pad
    let w0 = h0 | (h1 << 26);
    let w1 = (h1 >> 6) | (h2 << 20);
    let w2 = (h2 >> 12) | (h3 << 14);
    let w3 = (h3 >> 18) | (h4 << 8);
    let mut f = w0 as u64 + le32(key, 16) as u64;
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&(f as u32).to_le_bytes());
    f = w1 as u64 + le32(key, 20) as u64 + (f >> 32);
    out[4..8].copy_from_slice(&(f as u32).to_le_bytes());
    f = w2 as u64 + le32(key, 24) as u64 + (f >> 32);
    out[8..12].copy_from_slice(&(f as u32).to_le_bytes());
    f = w3 as u64 + le32(key, 28) as u64 + (f >> 32);
    out[12..].copy_from_slice(&(f as u32).to_le_bytes());
    out
}

fn aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut otk = [0u8; 32];
    let mut blk = chacha20_block(key, 0, nonce);
    otk.copy_from_slice(&blk[..32]);
    wipe(&mut blk);
    let pad = |n: usize| (16 - n % 16) % 16;
    let mut m = Vec::with_capacity(aad.len() + ct.len() + 32);
    m.extend_from_slice(aad);
    m.resize(m.len() + pad(aad.len()), 0);
    m.extend_from_slice(ct);
    m.resize(m.len() + pad(ct.len()), 0);
    m.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    m.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    let t = poly1305(&otk, &m);
    wipe(&mut otk);
    t
}

/// ChaCha20-Poly1305 encryption in place; returns the 16-byte tag.
pub fn chapoly_encrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    chacha20_xor(key, 1, nonce, data);
    aead_tag(key, nonce, aad, data)
}

/// ChaCha20-Poly1305 decryption in place; the tag is checked first and
/// `BadTag` leaves the data untouched.
pub fn chapoly_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> Result<(), CryptoError> {
    if !super::aead::ct_eq(&aead_tag(key, nonce, aad, data), tag) {
        return Err(CryptoError::BadTag);
    }
    chacha20_xor(key, 1, nonce, data);
    Ok(())
}

/// AES-CMAC (RFC 4493) of `msg`.
pub fn aes_cmac(key: &[u8], msg: &[u8]) -> Result<[u8; 16], CryptoError> {
    let aes = Aes::new(key)?;
    let dbl = |b: [u8; 16]| {
        let mut o = [0u8; 16];
        for i in 0..15 {
            o[i] = (b[i] << 1) | (b[i + 1] >> 7);
        }
        o[15] = (b[15] << 1) ^ if b[0] & 0x80 != 0 { 0x87 } else { 0 };
        o
    };
    let mut l = [0u8; 16];
    aes.encrypt_block(&mut l);
    let k1 = dbl(l);
    let k2 = dbl(k1);
    let n = msg.len().div_ceil(16).max(1);
    let mut x = [0u8; 16];
    for i in 0..n {
        let mut b = [0u8; 16];
        let ch = &msg[(i * 16).min(msg.len())..((i + 1) * 16).min(msg.len())];
        b[..ch.len()].copy_from_slice(ch);
        if i + 1 == n {
            let k = if ch.len() == 16 {
                k1
            } else {
                b[ch.len()] = 0x80;
                k2
            };
            for j in 0..16 {
                b[j] ^= k[j];
            }
        }
        for j in 0..16 {
            x[j] ^= b[j];
        }
        aes.encrypt_block(&mut x);
    }
    Ok(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    /// RFC 8439 section 2.3.2.
    #[test]
    fn chacha20_block_rfc8439() {
        let key: [u8; 32] = (0..32u8).collect::<Vec<u8>>().try_into().unwrap();
        let nonce: [u8; 12] = h("000000090000004a00000000").try_into().unwrap();
        let b = chacha20_block(&key, 1, &nonce);
        assert_eq!(
            b.to_vec(),
            h("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e
               d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")
        );
    }

    /// RFC 8439 section 2.5.2.
    #[test]
    fn poly1305_rfc8439() {
        let key: [u8; 32] =
            h("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b").try_into().unwrap();
        let t = poly1305(&key, b"Cryptographic Forum Research Group");
        assert_eq!(t.to_vec(), h("a8061dc1305136c6c22b8baf0c0127a9"));
    }

    /// RFC 8439 section 2.8.2.
    #[test]
    fn chapoly_rfc8439() {
        let key: [u8; 32] = (0x80..=0x9fu8).collect::<Vec<u8>>().try_into().unwrap();
        let nonce: [u8; 12] = h("070000004041424344454647").try_into().unwrap();
        let aad = h("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut d = pt.to_vec();
        let tag = chapoly_encrypt(&key, &nonce, &aad, &mut d);
        assert_eq!(d[..16].to_vec(), h("d31a8d34648e60db7b86afbc53ef7ec2"));
        assert_eq!(tag.to_vec(), h("1ae10b594f09e26a7e902ecbd0600691"));
        chapoly_decrypt(&key, &nonce, &aad, &mut d, &tag).unwrap();
        assert_eq!(&d[..], &pt[..]);
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(chapoly_decrypt(&key, &nonce, &aad, &mut d, &bad).is_err());
    }

    /// RFC 4493 section 4.
    #[test]
    fn aes_cmac_rfc4493() {
        let key = h("2b7e151628aed2a6abf7158809cf4f3c");
        assert_eq!(aes_cmac(&key, b"").unwrap().to_vec(), h("bb1d6929e95937287fa37d129b756746"));
        let m = h("6bc1bee22e409f96e93d7e117393172a");
        assert_eq!(aes_cmac(&key, &m).unwrap().to_vec(), h("070a16b46b4d4144f79bdd9dd04a287c"));
        let m = h("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411");
        assert_eq!(aes_cmac(&key, &m).unwrap().to_vec(), h("dfa66747de9ae63030ca32611497c827"));
    }
}
