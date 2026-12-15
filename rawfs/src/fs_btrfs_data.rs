//! Checksums and decompression of btrfs data, as far as reading needs them.

use crate::fs_core::{FsError, Result};
use std::io::Read;

/// The checksum algorithm of a volume (superblock offset 0xC4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Csum {
    Crc32c,
    Xxhash,
    Sha256,
    Blake2,
}

impl Csum {
    pub fn from_type(t: u16) -> Option<Csum> {
        match t {
            0 => Some(Csum::Crc32c),
            1 => Some(Csum::Xxhash),
            2 => Some(Csum::Sha256),
            3 => Some(Csum::Blake2),
            _ => None,
        }
    }

    /// Bytes of one checksum on disk.
    pub fn size(self) -> usize {
        match self {
            Csum::Crc32c => 4,
            Csum::Xxhash => 8,
            Csum::Sha256 | Csum::Blake2 => 32,
        }
    }

    /// The checksum of `data`, padded to 32 bytes.
    pub fn of(self, data: &[u8]) -> [u8; 32] {
        use blake2::digest::consts::U32;
        use sha2::Digest;
        let mut out = [0u8; 32];
        match self {
            Csum::Crc32c => out[..4].copy_from_slice(&super::crc32c::crc32c(data).to_le_bytes()),
            Csum::Xxhash => {
                out[..8].copy_from_slice(&xxhash_rust::xxh64::xxh64(data, 0).to_le_bytes())
            }
            Csum::Sha256 => out.copy_from_slice(&sha2::Sha256::digest(data)),
            Csum::Blake2 => out.copy_from_slice(&blake2::Blake2b::<U32>::digest(data)),
        }
        out
    }

    /// Whether `stored` (at least `size` bytes) is the checksum of `data`.
    pub fn matches(self, stored: &[u8], data: &[u8]) -> bool {
        use blake2::digest::consts::U32;
        use sha2::Digest;
        let n = self.size();
        let Some(stored) = stored.get(..n) else {
            return false;
        };
        match self {
            Csum::Crc32c => stored == super::crc32c::crc32c(data).to_le_bytes(),
            Csum::Xxhash => stored == xxhash_rust::xxh64::xxh64(data, 0).to_le_bytes(),
            Csum::Sha256 => stored == sha2::Sha256::digest(data).as_slice(),
            Csum::Blake2 => stored == blake2::Blake2b::<U32>::digest(data).as_slice(),
        }
    }
}

/// The largest amount one compressed extent expands to.
const MAX_EXPANDED: usize = 1 << 20;

fn damaged() -> FsError {
    FsError::Corrupt("compressed data cannot be decompressed".into())
}

/// Expands a compressed extent (1 zlib, 2 LZO, 3 zstd) to `len` bytes.
pub fn decompress(method: u8, input: &[u8], len: usize, sector: usize) -> Result<Vec<u8>> {
    if len > MAX_EXPANDED {
        return Err(damaged());
    }
    let mut out = match method {
        1 => miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(input, len)
            .map_err(|_| damaged())?,
        2 => lzo(input, len, sector)?,
        3 => {
            let mut dec = ruzstd::decoding::StreamingDecoder::new(input).map_err(|_| damaged())?;
            let mut out = vec![0u8; len];
            let mut got = 0;
            while got < len {
                let n = dec.read(&mut out[got..]).map_err(|_| damaged())?;
                if n == 0 {
                    break;
                }
                got += n;
            }
            out.truncate(got);
            out
        }
        _ => {
            return Err(FsError::Unsupported(format!(
                "compressed file (method {}) is not supported in this version",
                method
            )));
        }
    };
    out.resize(len, 0);
    Ok(out)
}

/// btrfs frames LZO as: total length, then one segment per sector of input,
/// each with its length; a length never crosses a sector boundary.
fn lzo(input: &[u8], len: usize, sector: usize) -> Result<Vec<u8>> {
    let word = |at: usize| -> Result<usize> {
        let b = input.get(at..at + 4).ok_or_else(damaged)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let total = word(0)?.min(input.len());
    let mut at = 4;
    let mut out = Vec::with_capacity(len);
    let mut segment = vec![0u8; sector];
    while at < total && out.len() < len {
        if sector - at % sector < 4 {
            at += sector - at % sector;
        }
        let n = word(at)?;
        at += 4;
        let packed = input.get(at..at + n).ok_or_else(damaged)?;
        let got = lzokay::decompress::decompress(packed, &mut segment).map_err(|_| damaged())?;
        out.extend_from_slice(&segment[..got]);
        at += n;
    }
    Ok(out)
}
