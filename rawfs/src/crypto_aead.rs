//! AES-GCM (NIST SP 800-38D) and AES-CCM (RFC 3610 / SP 800-38C).

use super::{Aes, CryptoError, block, xor16};

// ---------------------------------------------------------------- GCM ----

fn mulx(v: u128) -> u128 {
    if v & 1 != 0 {
        (v >> 1) ^ (0xE1u128 << 120)
    } else {
        v >> 1
    }
}

/// GHASH with a 4-bit table.
struct Ghash {
    tab: [u128; 16],
    red: [u128; 16],
}

impl Ghash {
    fn new(h: u128) -> Ghash {
        let mut tab = [0u128; 16];
        tab[8] = h;
        tab[4] = mulx(tab[8]);
        tab[2] = mulx(tab[4]);
        tab[1] = mulx(tab[2]);
        for i in 1..16usize {
            if !i.is_power_of_two() {
                let low = i & i.wrapping_neg();
                tab[i] = tab[low] ^ tab[i ^ low];
            }
        }
        let mut red = [0u128; 16];
        for (r, slot) in red.iter_mut().enumerate() {
            let mut v = r as u128;
            for _ in 0..4 {
                v = mulx(v);
            }
            *slot = v;
        }
        Ghash { tab, red }
    }

    /// y = (y ^ x) * H
    fn absorb(&self, y: &mut u128, x: &[u8]) {
        let mut b = [0u8; 16];
        b[..x.len()].copy_from_slice(x);
        let v = *y ^ u128::from_be_bytes(b);
        let mut z = 0u128;
        for k in (0..32).rev() {
            let nib = ((v >> (4 * (31 - k))) & 15) as usize;
            if k == 31 {
                z = self.tab[nib];
            } else {
                z = (z >> 4) ^ self.red[(z & 15) as usize] ^ self.tab[nib];
            }
        }
        *y = z;
    }
}

fn ghash_all(g: &Ghash, aad: &[u8], ct: &[u8]) -> u128 {
    let mut y = 0u128;
    for c in aad.chunks(16) {
        g.absorb(&mut y, c);
    }
    for c in ct.chunks(16) {
        g.absorb(&mut y, c);
    }
    let mut l = [0u8; 16];
    l[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    l[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    g.absorb(&mut y, &l);
    y
}

fn inc32(c: &mut [u8; 16]) {
    let n = u32::from_be_bytes([c[12], c[13], c[14], c[15]]).wrapping_add(1);
    c[12..].copy_from_slice(&n.to_be_bytes());
}

fn gcm_ctr(aes: &Aes, j0: &[u8; 16], data: &mut [u8]) {
    let mut ctr = *j0;
    for ch in data.chunks_mut(16) {
        inc32(&mut ctr);
        let mut ks = ctr;
        aes.encrypt_block(&mut ks);
        for (d, k) in ch.iter_mut().zip(ks.iter()) {
            *d ^= *k;
        }
    }
}

fn gcm_setup(key: &[u8], iv: &[u8]) -> Result<(Aes, Ghash, [u8; 16]), CryptoError> {
    if iv.is_empty() {
        return Err(CryptoError::DataLength);
    }
    let aes = Aes::new(key)?;
    let mut hb = [0u8; 16];
    aes.encrypt_block(&mut hb);
    let g = Ghash::new(u128::from_be_bytes(hb));
    let j0 = if iv.len() == 12 {
        let mut j = [0u8; 16];
        j[..12].copy_from_slice(iv);
        j[15] = 1;
        j
    } else {
        let mut y = 0u128;
        for c in iv.chunks(16) {
            g.absorb(&mut y, c);
        }
        let mut l = [0u8; 16];
        l[8..].copy_from_slice(&((iv.len() as u64) * 8).to_be_bytes());
        g.absorb(&mut y, &l);
        y.to_be_bytes()
    };
    Ok((aes, g, j0))
}

/// GCM encryption in place; returns the 16-byte tag.
pub fn gcm_encrypt(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    data: &mut [u8],
) -> Result<[u8; 16], CryptoError> {
    let (aes, g, j0) = gcm_setup(key, iv)?;
    gcm_ctr(&aes, &j0, data);
    let s = ghash_all(&g, aad, data);
    let mut e = j0;
    aes.encrypt_block(&mut e);
    Ok((u128::from_be_bytes(e) ^ s).to_be_bytes())
}

/// GCM decryption in place. The tag is checked first and `BadTag` leaves the
/// data untouched. `tag` may be shorter than 16 bytes (at least 4).
pub fn gcm_decrypt(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> Result<(), CryptoError> {
    if tag.len() < 4 || tag.len() > 16 {
        return Err(CryptoError::DataLength);
    }
    let (aes, g, j0) = gcm_setup(key, iv)?;
    let s = ghash_all(&g, aad, data);
    let mut e = j0;
    aes.encrypt_block(&mut e);
    let want = (u128::from_be_bytes(e) ^ s).to_be_bytes();
    if !ct_eq(&want[..tag.len()], tag) {
        return Err(CryptoError::BadTag);
    }
    gcm_ctr(&aes, &j0, data);
    Ok(())
}

/// Comparison that does not stop at the first difference.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

// ---------------------------------------------------------------- CCM ----

fn ccm_mac(
    aes: &Aes,
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
    tag_len: usize,
) -> Result<[u8; 16], CryptoError> {
    let q = 15 - nonce.len();
    if !(7..=13).contains(&nonce.len())
        || !(4..=16).contains(&tag_len)
        || !tag_len.is_multiple_of(2)
    {
        return Err(CryptoError::DataLength);
    }
    if q < 8 && (msg.len() as u64) >= (1u64 << (8 * q)) {
        return Err(CryptoError::DataLength);
    }
    let mut b0 = [0u8; 16];
    b0[0] = (if aad.is_empty() { 0 } else { 0x40 })
        | ((((tag_len - 2) / 2) as u8) << 3)
        | (q as u8 - 1);
    b0[1..1 + nonce.len()].copy_from_slice(nonce);
    let ml = (msg.len() as u64).to_be_bytes();
    b0[16 - q..].copy_from_slice(&ml[8 - q..]);
    let mut x = b0;
    aes.encrypt_block(&mut x);
    if !aad.is_empty() {
        let mut hdr = Vec::new();
        if aad.len() < 0xFF00 {
            hdr.extend_from_slice(&(aad.len() as u16).to_be_bytes());
        } else {
            hdr.extend_from_slice(&[0xFF, 0xFE]);
            hdr.extend_from_slice(&(aad.len() as u32).to_be_bytes());
        }
        hdr.extend_from_slice(aad);
        for c in hdr.chunks(16) {
            let mut b = [0u8; 16];
            b[..c.len()].copy_from_slice(c);
            xor16(&mut x, &b);
            aes.encrypt_block(&mut x);
        }
    }
    for c in msg.chunks(16) {
        let mut b = [0u8; 16];
        b[..c.len()].copy_from_slice(c);
        xor16(&mut x, &b);
        aes.encrypt_block(&mut x);
    }
    Ok(x)
}

fn ccm_ctr(aes: &Aes, nonce: &[u8], data: &mut [u8]) -> [u8; 16] {
    let q = 15 - nonce.len();
    let mut a = [0u8; 16];
    a[0] = q as u8 - 1;
    a[1..1 + nonce.len()].copy_from_slice(nonce);
    let mut s0 = a;
    aes.encrypt_block(&mut s0);
    for (i, ch) in data.chunks_mut(16).enumerate() {
        let ctr = (i as u64 + 1).to_be_bytes();
        a[16 - q..].copy_from_slice(&ctr[8 - q..]);
        let mut ks = a;
        aes.encrypt_block(&mut ks);
        for (d, k) in ch.iter_mut().zip(ks.iter()) {
            *d ^= *k;
        }
    }
    s0
}

/// CCM encryption in place; returns the tag of `tag_len` bytes (even, 4..=16).
pub fn ccm_encrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag_len: usize,
) -> Result<Vec<u8>, CryptoError> {
    let aes = Aes::new(key)?;
    let mac = ccm_mac(&aes, nonce, aad, data, tag_len)?;
    let s0 = ccm_ctr(&aes, nonce, data);
    let mut t = block(&mac);
    xor16(&mut t, &s0);
    Ok(t[..tag_len].to_vec())
}

/// CCM decryption in place. The plaintext is only kept when the tag matches;
/// on `BadTag` the data is restored to the ciphertext.
pub fn ccm_decrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> Result<(), CryptoError> {
    let aes = Aes::new(key)?;
    let saved = data.to_vec();
    let s0 = ccm_ctr(&aes, nonce, data);
    let mac = ccm_mac(&aes, nonce, aad, data, tag.len())?;
    let mut t = block(&mac);
    xor16(&mut t, &s0);
    if !ct_eq(&t[..tag.len()], tag) {
        data.copy_from_slice(&saved);
        return Err(CryptoError::BadTag);
    }
    Ok(())
}
