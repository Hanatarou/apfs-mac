//! The block ciphers of the disk-encryption formats behind one type
//! (AES, Serpent, Twofish) and the modes dm-crypt builds on them: XTS, CBC,
//! ECB and CTR. The AES-only functions of `crypto.rs` stay for the other
//! formats; this is what LUKS uses.

use super::{Aes, CryptoError, Serpent, Twofish};

/// The block cipher algorithms LUKS can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    /// AES (128/192/256-bit keys).
    Aes,
    /// Serpent (128/192/256-bit keys, Linux byte layout).
    Serpent,
    /// Twofish (128/192/256-bit keys).
    Twofish,
}

impl Alg {
    /// The name dm-crypt and LUKS use.
    pub fn from_name(n: &str) -> Option<Alg> {
        match n {
            "aes" => Some(Alg::Aes),
            "serpent" => Some(Alg::Serpent),
            "twofish" => Some(Alg::Twofish),
            _ => None,
        }
    }
}

/// A keyed block cipher of 16-byte blocks.
pub enum Block {
    /// AES.
    Aes(Aes),
    /// Serpent.
    Serpent(Box<Serpent>),
    /// Twofish.
    Twofish(Box<Twofish>),
}

impl Block {
    /// Keys `alg`; 16, 24 or 32 bytes.
    pub fn new(alg: Alg, key: &[u8]) -> Result<Block, CryptoError> {
        if ![16, 24, 32].contains(&key.len()) {
            return Err(CryptoError::KeyLength);
        }
        Ok(match alg {
            Alg::Aes => Block::Aes(Aes::new(key)?),
            Alg::Serpent => Block::Serpent(Box::new(Serpent::new(key)?)),
            Alg::Twofish => Block::Twofish(Box::new(Twofish::new(key)?)),
        })
    }

    /// Encrypts one block.
    #[inline]
    pub fn encrypt_block(&self, b: &mut [u8; 16]) {
        match self {
            Block::Aes(c) => c.encrypt_block(b),
            Block::Serpent(c) => c.encrypt_block(b),
            Block::Twofish(c) => c.encrypt_block(b),
        }
    }

    /// Decrypts one block.
    #[inline]
    pub fn decrypt_block(&self, b: &mut [u8; 16]) {
        match self {
            Block::Aes(c) => c.decrypt_block(b),
            Block::Serpent(c) => c.decrypt_block(b),
            Block::Twofish(c) => c.decrypt_block(b),
        }
    }
}

fn load(b: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    o.copy_from_slice(&b[..16]);
    o
}

fn xor16(a: &mut [u8; 16], b: &[u8; 16]) {
    for i in 0..16 {
        a[i] ^= b[i];
    }
}

/// XTS (IEEE 1619) over any of the block ciphers: the key is the data key
/// followed by the tweak key, each 16, 24 or 32 bytes.
pub struct XtsAny {
    data: Block,
    tweak: Block,
}

impl XtsAny {
    /// `key` is 32, 48 or 64 bytes.
    pub fn new(alg: Alg, key: &[u8]) -> Result<XtsAny, CryptoError> {
        if key.len() % 2 != 0 {
            return Err(CryptoError::KeyLength);
        }
        let h = key.len() / 2;
        Ok(XtsAny { data: Block::new(alg, &key[..h])?, tweak: Block::new(alg, &key[h..])? })
    }

    fn run(&self, tweak: &[u8; 16], data: &mut [u8], enc: bool) -> Result<(), CryptoError> {
        if !data.len().is_multiple_of(16) {
            return Err(CryptoError::DataLength);
        }
        let mut t = *tweak;
        self.tweak.encrypt_block(&mut t);
        for c in data.chunks_exact_mut(16) {
            let mut b = load(c);
            xor16(&mut b, &t);
            if enc {
                self.data.encrypt_block(&mut b);
            } else {
                self.data.decrypt_block(&mut b);
            }
            xor16(&mut b, &t);
            c.copy_from_slice(&b);
            let carry = t[15] >> 7;
            for i in (1..16).rev() {
                t[i] = (t[i] << 1) | (t[i - 1] >> 7);
            }
            t[0] = (t[0] << 1) ^ if carry != 0 { 0x87 } else { 0 };
        }
        Ok(())
    }

    /// Encrypts one data unit in place (`tweak` is the 16-byte IV).
    pub fn encrypt(&self, tweak: &[u8; 16], data: &mut [u8]) -> Result<(), CryptoError> {
        self.run(tweak, data, true)
    }

    /// Decrypts one data unit in place.
    pub fn decrypt(&self, tweak: &[u8; 16], data: &mut [u8]) -> Result<(), CryptoError> {
        self.run(tweak, data, false)
    }
}

/// CBC encryption of whole blocks, in place.
pub fn cbc_encrypt(c: &Block, iv: &[u8; 16], data: &mut [u8]) -> Result<(), CryptoError> {
    if !data.len().is_multiple_of(16) {
        return Err(CryptoError::DataLength);
    }
    let mut prev = *iv;
    for ch in data.chunks_exact_mut(16) {
        let mut b = load(ch);
        xor16(&mut b, &prev);
        c.encrypt_block(&mut b);
        ch.copy_from_slice(&b);
        prev = b;
    }
    Ok(())
}

/// CBC decryption of whole blocks, in place.
pub fn cbc_decrypt(c: &Block, iv: &[u8; 16], data: &mut [u8]) -> Result<(), CryptoError> {
    if !data.len().is_multiple_of(16) {
        return Err(CryptoError::DataLength);
    }
    let mut prev = *iv;
    for ch in data.chunks_exact_mut(16) {
        let cur = load(ch);
        let mut b = cur;
        c.decrypt_block(&mut b);
        xor16(&mut b, &prev);
        ch.copy_from_slice(&b);
        prev = cur;
    }
    Ok(())
}

/// ECB over whole blocks, in place.
pub fn ecb_crypt(c: &Block, data: &mut [u8], enc: bool) -> Result<(), CryptoError> {
    if !data.len().is_multiple_of(16) {
        return Err(CryptoError::DataLength);
    }
    for ch in data.chunks_exact_mut(16) {
        let mut b = load(ch);
        if enc {
            c.encrypt_block(&mut b);
        } else {
            c.decrypt_block(&mut b);
        }
        ch.copy_from_slice(&b);
    }
    Ok(())
}

/// CTR as Linux `ctr(cipher)`: the 16-byte counter block is incremented as
/// one big-endian number. Encryption and decryption are the same.
pub fn ctr_crypt(c: &Block, iv: &[u8; 16], data: &mut [u8]) {
    let mut ctr = *iv;
    for ch in data.chunks_mut(16) {
        let mut ks = ctr;
        c.encrypt_block(&mut ks);
        for (d, k) in ch.iter_mut().zip(ks.iter()) {
            *d ^= *k;
        }
        for i in (0..16).rev() {
            ctr[i] = ctr[i].wrapping_add(1);
            if ctr[i] != 0 {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    fn iv_of(first: &[u8]) -> [u8; 16] {
        let mut t = [0u8; 16];
        t[..first.len()].copy_from_slice(first);
        t
    }

    /// `serpent_xts_tv_template` and `tf_xts_tv_template` of the kernel
    /// (crypto/testmgr.h), which the LUKS `serpent-xts-plain64` and
    /// `twofish-xts-plain64` ciphers must agree with.
    #[test]
    fn xts_kernel_vectors() {
        let zero_key = [0u8; 32];
        let k2: Vec<u8> = [vec![0x11u8; 16], vec![0x22u8; 16]].concat();
        let iv2 = iv_of(&[0x33, 0x33, 0x33, 0x33, 0x33]);
        let p2 = [0x44u8; 32];
        for (alg, z, t) in [
            (
                Alg::Serpent,
                "e108b81d2cf53364c81204c7b370e8c46a31c5f300cab916dee27766f7fe6208",
                "1a0a095fcd0707984186" .to_string() + "12afb3d76813ed81cd0687431abb133dd61e2be177be",
            ),
            (
                Alg::Twofish,
                "4bc9444a11a3efac3074e44452779743a760b2452ef900909faafd896e9d4ae0",
                "570e8fe52a35614f32d3bd360515442c5806f7f800a8b6d5c62892dbd834a2e9".to_string(),
            ),
        ] {
            let x = XtsAny::new(alg, &zero_key).unwrap();
            let mut d = [0u8; 32];
            x.encrypt(&[0u8; 16], &mut d).unwrap();
            assert_eq!(d.to_vec(), h(z));
            x.decrypt(&[0u8; 16], &mut d).unwrap();
            assert_eq!(d, [0u8; 32]);
            let x = XtsAny::new(alg, &k2).unwrap();
            let mut d = p2;
            x.encrypt(&iv2, &mut d).unwrap();
            assert_eq!(d.to_vec(), h(&t));
        }
    }

    #[test]
    fn aes_xts_matches_the_aes_only_xts() {
        let key: Vec<u8> = (0..64u8).collect();
        let a = super::super::Xts::new(&key).unwrap();
        let g = XtsAny::new(Alg::Aes, &key).unwrap();
        let mut d1: Vec<u8> = (0..512u32).map(|i| (i * 3) as u8).collect();
        let mut d2 = d1.clone();
        let t = iv_of(&[9, 8, 7]);
        a.encrypt(&t, &mut d1).unwrap();
        g.encrypt(&t, &mut d2).unwrap();
        assert_eq!(d1, d2);
    }

    #[test]
    fn cbc_ecb_ctr_round_trips() {
        for alg in [Alg::Aes, Alg::Serpent, Alg::Twofish] {
            let key: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(5)).collect();
            let c = Block::new(alg, &key).unwrap();
            let plain: Vec<u8> = (0..64u32).map(|i| (i * 13 + 1) as u8).collect();
            let iv = iv_of(&[1, 2, 3]);
            let mut d = plain.clone();
            cbc_encrypt(&c, &iv, &mut d).unwrap();
            assert_ne!(d, plain);
            cbc_decrypt(&c, &iv, &mut d).unwrap();
            assert_eq!(d, plain);
            ecb_crypt(&c, &mut d, true).unwrap();
            assert_ne!(d, plain);
            ecb_crypt(&c, &mut d, false).unwrap();
            assert_eq!(d, plain);
            ctr_crypt(&c, &iv, &mut d);
            assert_ne!(d, plain);
            ctr_crypt(&c, &iv, &mut d);
            assert_eq!(d, plain);
        }
    }

    /// AES-256-CBC, NIST SP 800-38A F.2.5 first block.
    #[test]
    fn aes_cbc_nist_block() {
        let key = h("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let iv: [u8; 16] = h("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let c = Block::new(Alg::Aes, &key).unwrap();
        let mut d = h("6bc1bee22e409f96e93d7e117393172a");
        cbc_encrypt(&c, &iv, &mut d).unwrap();
        assert_eq!(d, h("f58c4c04d6e5f1ba779eabfb5f7bfbd6"));
    }
}
