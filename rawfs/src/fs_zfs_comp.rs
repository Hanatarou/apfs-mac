//! fs_zfs_comp — the block compressions of ZFS: lzjb, gzip (zlib),
//! zle, lz4 and zstd. Each decompressor fills exactly `len` bytes or fails;
//! none reads or writes outside its buffers.

use crate::fs_core::{FsError, Result};

/// Compression numbers (`enum zio_compress`).
pub const C_INHERIT: u8 = 0;
pub const C_ON: u8 = 1;
pub const C_OFF: u8 = 2;
pub const C_LZJB: u8 = 3;
pub const C_EMPTY: u8 = 4;
pub const C_GZIP_1: u8 = 5;
pub const C_GZIP_9: u8 = 13;
pub const C_ZLE: u8 = 14;
pub const C_LZ4: u8 = 15;
pub const C_ZSTD: u8 = 16;

/// Name of a compression, for messages.
pub fn name(c: u8) -> String {
    match c {
        C_INHERIT => "inherit".into(),
        C_ON => "on".into(),
        C_OFF => "off".into(),
        C_LZJB => "lzjb".into(),
        C_EMPTY => "empty".into(),
        C_GZIP_1..=C_GZIP_9 => format!("gzip-{}", c - C_GZIP_1 + 1),
        C_ZLE => "zle".into(),
        C_LZ4 => "lz4".into(),
        C_ZSTD => "zstd".into(),
        _ => format!("compression {c}"),
    }
}

fn damaged(what: &str) -> FsError {
    FsError::Corrupt(format!("zfs: {what} data cannot be decompressed"))
}

/// Expands `src` (compressed with `c`) into exactly `len` bytes.
pub fn decompress(c: u8, src: &[u8], len: usize) -> Result<Vec<u8>> {
    let mut out = match c {
        C_OFF | C_INHERIT | C_ON if src.len() >= len => return Ok(src[..len].to_vec()),
        C_EMPTY => vec![0u8; len],
        C_LZJB => lzjb(src, len)?,
        C_GZIP_1..=C_GZIP_9 => miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(src, len)
            .map_err(|_| damaged("gzip"))?,
        C_ZLE => zle(src, len)?,
        C_LZ4 => lz4_zfs(src, len)?,
        C_ZSTD => zstd_zfs(src, len)?,
        _ => {
            return Err(FsError::Unsupported(format!(
                "zfs: block compressed with {}",
                name(c)
            )));
        }
    };
    // A decoder that ends short found damage; padding with zeros would pass
    // it off as data.
    if out.len() < len {
        return Err(damaged(&name(c)));
    }
    out.truncate(len);
    Ok(out)
}

fn lzjb(src: &[u8], len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    let (mut s, mut copymask, mut copymap) = (0usize, 1u32 << 7, 0u8);
    while out.len() < len {
        copymask <<= 1;
        if copymask == 1 << 8 {
            copymask = 1;
            copymap = *src.get(s).ok_or_else(|| damaged("lzjb"))?;
            s += 1;
        }
        if copymap as u32 & copymask != 0 {
            let b = src.get(s..s + 2).ok_or_else(|| damaged("lzjb"))?;
            let mlen = (b[0] >> 2) as usize + 3;
            let off = (((b[0] as usize) << 8) | b[1] as usize) & 0x3ff;
            s += 2;
            if off == 0 || off > out.len() {
                return Err(damaged("lzjb"));
            }
            let mut from = out.len() - off;
            for _ in 0..mlen {
                if out.len() >= len {
                    break;
                }
                out.push(out[from]);
                from += 1;
            }
        } else {
            out.push(*src.get(s).ok_or_else(|| damaged("lzjb"))?);
            s += 1;
        }
    }
    Ok(out)
}

fn zle(src: &[u8], len: usize) -> Result<Vec<u8>> {
    const N: usize = 64;
    let mut out = Vec::with_capacity(len);
    let mut s = 0;
    while s < src.len() && out.len() < len {
        let n = src[s] as usize + 1;
        s += 1;
        if n <= N {
            let lit = src.get(s..s + n).ok_or_else(|| damaged("zle"))?;
            out.extend_from_slice(lit);
            s += n;
        } else {
            out.resize(out.len() + n - N, 0);
        }
    }
    if out.len() < len {
        return Err(damaged("zle"));
    }
    out.truncate(len);
    Ok(out)
}

/// `zle_compress` (n = 64): runs of zeros become one length byte. `None`
/// when the result would not be smaller than the input, as the kernel's
/// "returns the source length" does.
pub fn zle_compress(src: &[u8]) -> Option<Vec<u8>> {
    const N: usize = 64;
    let mut out: Vec<u8> = Vec::with_capacity(src.len());
    let mut s = 0usize;
    while s < src.len() && out.len() + 1 < src.len() {
        let first = s;
        if src[s] == 0 {
            let last = (s + (256 - N)).min(src.len());
            while s < last && src[s] == 0 {
                s += 1;
            }
            out.push((s - first - 1 + N) as u8);
        } else {
            if src.len() - out.len() < N {
                break;
            }
            let last = (s + N).min(src.len());
            let at = out.len();
            out.push(0);
            while s < last && (src[s] != 0 || (s + 1 < src.len() && src[s + 1] != 0)) {
                out.push(src[s]);
                s += 1;
            }
            out[at] = (s - first - 1) as u8;
        }
    }
    (s == src.len() && out.len() < src.len()).then_some(out)
}

/// ZFS frames LZ4 as a 4-byte big-endian length, then one raw LZ4 block.
fn lz4_zfs(src: &[u8], len: usize) -> Result<Vec<u8>> {
    let n = src.get(..4).ok_or_else(|| damaged("lz4"))?;
    let n = u32::from_be_bytes(n.try_into().unwrap()) as usize;
    let body = src.get(4..4 + n).ok_or_else(|| damaged("lz4"))?;
    lz4_block(body, len)
}

/// Decodes one raw LZ4 block into at most `len` bytes.
pub fn lz4_block(src: &[u8], len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    let mut s = 0;
    let get = |s: usize| src.get(s).copied().ok_or_else(|| damaged("lz4"));
    while s < src.len() {
        let token = get(s)?;
        s += 1;
        let mut lit = (token >> 4) as usize;
        if lit == 15 {
            loop {
                let b = get(s)?;
                s += 1;
                lit += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        let l = src.get(s..s + lit).ok_or_else(|| damaged("lz4"))?;
        if out.len() + lit > len {
            return Err(damaged("lz4"));
        }
        out.extend_from_slice(l);
        s += lit;
        if s >= src.len() {
            break;
        }
        let off = get(s)? as usize | (get(s + 1)? as usize) << 8;
        s += 2;
        let mut m = (token & 15) as usize;
        if m == 15 {
            loop {
                let b = get(s)?;
                s += 1;
                m += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        m += 4;
        if off == 0 || off > out.len() || out.len() + m > len {
            return Err(damaged("lz4"));
        }
        let from = out.len() - off;
        for i in 0..m {
            out.push(out[from + i]);
        }
    }
    Ok(out)
}

/// ZFS frames zstd as: compressed length (big-endian u32), version and
/// level (u32), then a standard zstd frame.
fn zstd_zfs(src: &[u8], len: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let n = src.get(..4).ok_or_else(|| damaged("zstd"))?;
    let n = u32::from_be_bytes(n.try_into().unwrap()) as usize;
    let body = src
        .get(8..8usize.saturating_add(n))
        .ok_or_else(|| damaged("zstd"))?;
    // ZFS writes frames without the magic number; put it back.
    let mut framed = Vec::with_capacity(body.len() + 4);
    framed.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
    framed.extend_from_slice(body);
    let mut dec = ruzstd::decoding::StreamingDecoder::new(&framed[..])
        .map_err(|e| damaged(&format!("zstd: {e}")))?;
    let mut out = vec![0u8; len];
    let mut got = 0;
    while got < len {
        let k = dec
            .read(&mut out[got..])
            .map_err(|e| damaged(&format!("zstd: {e}")))?;
        if k == 0 {
            break;
        }
        got += k;
    }
    if got < len {
        return Err(damaged("zstd"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zle_runs() {
        // 3 literals, then 10 zeros (n = 64 + 10 - 1).
        let src = [2, b'a', b'b', b'c', 73];
        assert_eq!(zle(&src, 13).unwrap(), b"abc\0\0\0\0\0\0\0\0\0\0");
    }

    #[test]
    fn zle_compress_round_trips() {
        let mut src = vec![0u8; 256];
        src[..3].copy_from_slice(b"abc");
        src[100..104].copy_from_slice(&[1, 2, 3, 4]);
        let z = zle_compress(&src).expect("zeros compress");
        assert!(z.len() < src.len());
        assert_eq!(zle(&z, src.len()).unwrap(), src);
        // Nothing to gain: the caller keeps the bytes as they are.
        let noise: Vec<u8> = (1..=200u8).collect();
        assert!(zle_compress(&noise).is_none());
    }

    #[test]
    fn lz4_overlapping_match() {
        // "a" then a match of offset 1, length 7.
        let src = [0x13, b'a', 1, 0, 0x00];
        let _ = lz4_block(&src, 8);
        let src = [0x13, b'a', 1, 0];
        assert_eq!(lz4_block(&src, 8).unwrap(), b"aaaaaaaa");
    }
}
