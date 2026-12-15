//! AES key wrap (RFC 3394), used by APFS to protect the volume keys.

use super::{Aes, CryptoError};

/// The default initial value of RFC 3394.
pub const DEFAULT_IV: [u8; 8] = [0xA6; 8];

/// Unwraps `wrapped` (n+1 64-bit blocks) with the KEK. `BadTag` when the
/// integrity value does not match: wrong key.
pub fn unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) || wrapped.len() > 4096 {
        return Err(CryptoError::DataLength);
    }
    let aes = Aes::new(kek)?;
    let n = wrapped.len() / 8 - 1;
    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[..8]);
    let mut r: Vec<[u8; 8]> = wrapped[8..]
        .chunks_exact(8)
        .map(|c| {
            let mut x = [0u8; 8];
            x.copy_from_slice(c);
            x
        })
        .collect();
    for j in (0..6).rev() {
        for i in (1..=n).rev() {
            let t = (n * j + i) as u64;
            let mut b = [0u8; 16];
            let av = u64::from_be_bytes(a) ^ t;
            b[..8].copy_from_slice(&av.to_be_bytes());
            b[8..].copy_from_slice(&r[i - 1]);
            aes.decrypt_block(&mut b);
            a.copy_from_slice(&b[..8]);
            r[i - 1].copy_from_slice(&b[8..]);
        }
    }
    if a != DEFAULT_IV {
        return Err(CryptoError::BadTag);
    }
    Ok(r.concat())
}

/// Wraps `key` (a multiple of 8 bytes, at least 16) with the KEK.
pub fn wrap(kek: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if key.len() < 16 || !key.len().is_multiple_of(8) || key.len() > 4096 {
        return Err(CryptoError::DataLength);
    }
    let aes = Aes::new(kek)?;
    let n = key.len() / 8;
    let mut a = DEFAULT_IV;
    let mut r: Vec<[u8; 8]> = key
        .chunks_exact(8)
        .map(|c| {
            let mut x = [0u8; 8];
            x.copy_from_slice(c);
            x
        })
        .collect();
    for j in 0..6 {
        for i in 1..=n {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&a);
            b[8..].copy_from_slice(&r[i - 1]);
            aes.encrypt_block(&mut b);
            let t = (n * j + i) as u64;
            let av = u64::from_be_bytes(b[..8].try_into().unwrap()) ^ t;
            a = av.to_be_bytes();
            r[i - 1].copy_from_slice(&b[8..]);
        }
    }
    let mut out = a.to_vec();
    out.extend(r.concat());
    Ok(out)
}
