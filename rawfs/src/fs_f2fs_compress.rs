//! Compressed clusters: the LZO (with the LZO-RLE variant), LZ4 and ZSTD
//! decoders F2FS needs to read compressed files.
//!
//! A compressed cluster starts with COMPRESS_ADDR in its first address slot;
//! the other slots hold the blocks of the compressed data, which begin with
//! a 24-byte header (`clen`, `chksum`, four reserved words). The data
//! decompresses to exactly one cluster.

use super::layout::{SUPER_MAGIC, crc32, le16, le32};
use crate::fs_core::{FsError, Result};

pub const ALG_LZO: u8 = 0;
pub const ALG_LZ4: u8 = 1;
pub const ALG_ZSTD: u8 = 2;
pub const ALG_LZORLE: u8 = 3;
const HEADER: usize = 24;

fn damaged(what: &str) -> FsError {
    FsError::Corrupt(format!("compressed cluster: {what}"))
}

/// Decompresses one cluster whose compressed blocks are `data` into
/// `out_len` bytes.
pub fn decompress_cluster(
    alg: u8,
    data: &[u8],
    out_len: usize,
    check_sum: bool,
) -> Result<Vec<u8>> {
    if data.len() < HEADER {
        return Err(damaged("too short"));
    }
    let clen = le32(data, 0) as usize;
    if clen > data.len() - HEADER {
        return Err(damaged("length beyond its blocks"));
    }
    let src = &data[HEADER..HEADER + clen];
    if check_sum && le32(data, 4) != crc32(SUPER_MAGIC, src) {
        return Err(damaged("checksum mismatch"));
    }
    let out = match alg {
        ALG_LZO | ALG_LZORLE => lzo1x(src, out_len)?,
        ALG_LZ4 => lz4_block(src, out_len)?,
        ALG_ZSTD => zstd(src, out_len)?,
        a => {
            return Err(FsError::Unsupported(format!(
                "compression algorithm {a} is not known"
            )));
        }
    };
    if out.len() != out_len {
        return Err(damaged("wrong decompressed size"));
    }
    Ok(out)
}

fn zstd(src: &[u8], out_len: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut input = src;
    let mut dec =
        ruzstd::decoding::StreamingDecoder::new(&mut input).map_err(|_| damaged("zstd frame"))?;
    let mut out = vec![0u8; out_len];
    let mut got = 0;
    while got < out_len {
        let n = dec
            .read(&mut out[got..])
            .map_err(|_| damaged("zstd data"))?;
        if n == 0 {
            break;
        }
        got += n;
    }
    out.truncate(got);
    Ok(out)
}

/// LZ4 block format (no frame): sequences of literals and matches.
pub fn lz4_block(src: &[u8], out_len: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let mut ip = 0;
    let bad = || damaged("lz4 data");
    loop {
        let token = *src.get(ip).ok_or_else(bad)?;
        ip += 1;
        let mut lit = usize::from(token >> 4);
        if lit == 15 {
            loop {
                let b = *src.get(ip).ok_or_else(bad)?;
                ip += 1;
                lit += usize::from(b);
                if b != 255 {
                    break;
                }
            }
        }
        if ip + lit > src.len() || out.len() + lit > out_len {
            return Err(bad());
        }
        out.extend_from_slice(&src[ip..ip + lit]);
        ip += lit;
        if ip == src.len() {
            break;
        }
        if ip + 2 > src.len() {
            return Err(bad());
        }
        let off = usize::from(le16(src, ip));
        ip += 2;
        if off == 0 || off > out.len() {
            return Err(bad());
        }
        let mut mlen = usize::from(token & 15);
        if mlen == 15 {
            loop {
                let b = *src.get(ip).ok_or_else(bad)?;
                ip += 1;
                mlen += usize::from(b);
                if b != 255 {
                    break;
                }
            }
        }
        mlen += 4;
        if out.len() + mlen > out_len {
            return Err(bad());
        }
        let from = out.len() - off;
        for i in 0..mlen {
            let b = out[from + i];
            out.push(b);
        }
    }
    Ok(out)
}

/// LZO1X, including the run-length variant (LZO-RLE, a stream that starts
/// with 17 and a version byte, where a special long match encodes a run of
/// zero bytes).
pub fn lzo1x(src: &[u8], out_len: usize) -> Result<Vec<u8>> {
    let bad = || damaged("lzo data");
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let mut ip = 0usize;
    let byte = |ip: &mut usize| -> Result<usize> {
        let b = *src.get(*ip).ok_or_else(bad)?;
        *ip += 1;
        Ok(usize::from(b))
    };
    // A length continued by zero bytes: 255 for each zero, then the byte.
    let long = |ip: &mut usize, base: usize| -> Result<usize> {
        let mut t = base;
        loop {
            let b = *src.get(*ip).ok_or_else(bad)?;
            *ip += 1;
            if b != 0 {
                return Ok(t + usize::from(b));
            }
            t += 255;
            if t > 1 << 24 {
                return Err(bad());
            }
        }
    };
    let literals = |ip: &mut usize, out: &mut Vec<u8>, n: usize| -> Result<()> {
        if *ip + n > src.len() || out.len() + n > out_len {
            return Err(bad());
        }
        out.extend_from_slice(&src[*ip..*ip + n]);
        *ip += n;
        Ok(())
    };
    let copy_match = |out: &mut Vec<u8>, dist: usize, n: usize| -> Result<()> {
        if dist == 0 || dist > out.len() || out.len() + n > out_len {
            return Err(bad());
        }
        let from = out.len() - dist;
        for i in 0..n {
            let b = out[from + i];
            out.push(b);
        }
        Ok(())
    };
    let mut version = 0;
    if src.len() >= 5 && src[0] == 17 {
        version = src[1];
        ip = 2;
    }
    // state: 0 after a match with no trailing literals, 1..3 the number of
    // literals copied after a match, 4 after a literal run.
    let mut state;
    let first = *src.get(ip).ok_or_else(bad)?;
    if first > 17 {
        ip += 1;
        let t = usize::from(first) - 17;
        literals(&mut ip, &mut out, t)?;
        state = if t < 4 { t } else { 4 };
    } else {
        state = 0;
    }
    loop {
        let mut t = byte(&mut ip)?;
        let next;
        if t < 16 {
            if state == 0 {
                if t == 0 {
                    t = long(&mut ip, 15)?;
                }
                literals(&mut ip, &mut out, t + 3)?;
                state = 4;
                continue;
            }
            next = t & 3;
            let b = byte(&mut ip)?;
            if state != 4 {
                let dist = 1 + (t >> 2) + (b << 2);
                copy_match(&mut out, dist, 2)?;
            } else {
                let dist = 1 + 0x800 + (t >> 2) + (b << 2);
                copy_match(&mut out, dist, 3)?;
            }
        } else if t >= 64 {
            next = t & 3;
            let b = byte(&mut ip)?;
            let dist = 1 + ((t >> 2) & 7) + (b << 3);
            copy_match(&mut out, dist, (t >> 5) + 1)?;
        } else if t >= 32 {
            let mut len = (t & 31) + 2;
            if len == 2 {
                len = long(&mut ip, 31 + 2)?;
            }
            if ip + 2 > src.len() {
                return Err(bad());
            }
            let v = usize::from(le16(src, ip));
            ip += 2;
            next = v & 3;
            copy_match(&mut out, 1 + (v >> 2), len)?;
        } else {
            if ip + 2 > src.len() {
                return Err(bad());
            }
            let v = usize::from(le16(src, ip));
            if v & 0xFFFC == 0xFFFC && t & 0xF8 == 0x18 && version != 0 {
                // A run of zeros.
                let hi = usize::from(*src.get(ip + 2).ok_or_else(bad)?);
                let n = ((t & 7) | (hi << 3)) + 4;
                if out.len() + n > out_len {
                    return Err(bad());
                }
                out.resize(out.len() + n, 0);
                ip += 3;
                next = v & 3;
            } else {
                let far = (t & 8) << 11;
                let mut len = (t & 7) + 2;
                if len == 2 {
                    len = long(&mut ip, 7 + 2)?;
                }
                if ip + 2 > src.len() {
                    return Err(bad());
                }
                let v = usize::from(le16(src, ip));
                ip += 2;
                next = v & 3;
                let dist = far + (v >> 2);
                if dist == 0 {
                    // End of stream.
                    if ip != src.len() {
                        return Err(bad());
                    }
                    return Ok(out);
                }
                copy_match(&mut out, dist + 0x4000, len)?;
            }
        }
        literals(&mut ip, &mut out, next)?;
        state = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzo_matches_lzokay() {
        let mut data = Vec::new();
        for i in 0..20000u32 {
            data.extend_from_slice(format!("line {} {}\n", i % 97, i % 13).as_bytes());
        }
        data.extend(std::iter::repeat_n(0u8, 5000));
        let packed = lzokay::compress::compress(&data).expect("compress");
        assert_eq!(lzo1x(&packed, data.len()).expect("decode"), data);
    }

    #[test]
    fn lz4_literals_and_matches() {
        // "abcabcabcabc" + "xyz": literal "abc", match dist 3 len 9, then
        // the last literals.
        let src = [0x35, b'a', b'b', b'c', 3, 0, 0x30, b'x', b'y', b'z'];
        let out = lz4_block(&src, 15).expect("decode");
        assert_eq!(out, b"abcabcabcabcxyz");
    }
}
