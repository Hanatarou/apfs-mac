//! LZ4 block format (the raw format of `LZ4_compress_default` /
//! `LZ4_decompress_safe`, with no frame) as dm-vdo uses it for the
//! fragments of packed 4 KiB compressed blocks.
//!
//! The decoder is the kernel's "safe" one: nothing is read or written out of
//! bounds, offsets are checked against what was produced, the last five
//! bytes of the output must be literals, and the output must be exactly the
//! size asked (VDO insists on 4096 bytes). The encoder is a plain greedy
//! hash matcher that obeys the format's end-of-block rules; it exists to
//! produce blocks the decoder (and the kernel's) accepts.

/// The shortest match the format can express.
const MIN_MATCH: usize = 4;
/// The last bytes of a block are always literals.
const LAST_LITERALS: usize = 5;
/// A match may not start in the last 12 bytes.
const MF_LIMIT: usize = 12;
/// Hash table size of the encoder (entries).
const HASH_BITS: u32 = 12;

/// Decodes the LZ4 block `src` that must expand to exactly `out_len` bytes.
/// `None` for anything the kernel's `LZ4_decompress_safe` would refuse.
pub fn decompress(src: &[u8], out_len: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let mut ip = 0usize;
    if src.is_empty() {
        return None;
    }
    loop {
        let token = *src.get(ip)?;
        ip += 1;
        let mut lit = (token >> 4) as usize;
        if lit == 15 {
            loop {
                let b = *src.get(ip)?;
                ip += 1;
                lit = lit.checked_add(b as usize)?;
                if b != 255 {
                    break;
                }
            }
        }
        let lit_end = ip.checked_add(lit)?;
        if lit_end > src.len() || out.len().checked_add(lit)? > out_len {
            return None;
        }
        out.extend_from_slice(&src[ip..lit_end]);
        ip = lit_end;
        if ip == src.len() {
            // The last sequence holds literals only.
            break;
        }
        let off = (*src.get(ip)? as usize) | ((*src.get(ip + 1)? as usize) << 8);
        ip += 2;
        if off == 0 || off > out.len() {
            return None;
        }
        let mut mlen = (token & 15) as usize;
        if mlen == 15 {
            loop {
                let b = *src.get(ip)?;
                ip += 1;
                mlen = mlen.checked_add(b as usize)?;
                if b != 255 {
                    break;
                }
            }
        }
        mlen = mlen.checked_add(MIN_MATCH)?;
        let end = out.len().checked_add(mlen)?;
        // The last five bytes must be literals; nothing may pass the end.
        if end > out_len || end > out_len.checked_sub(LAST_LITERALS)? {
            return None;
        }
        let from = out.len() - off;
        for i in 0..mlen {
            let b = out[from + i];
            out.push(b);
        }
    }
    (out.len() == out_len).then_some(out)
}

fn hash(v: u32) -> usize {
    (v.wrapping_mul(2_654_435_761) >> (32 - HASH_BITS)) as usize
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn put_len(out: &mut Vec<u8>, mut n: usize) {
    while n >= 255 {
        out.push(255);
        n -= 255;
    }
    out.push(n as u8);
}

fn put_sequence(out: &mut Vec<u8>, lits: &[u8], m: Option<(usize, usize)>) {
    let ll = lits.len();
    let ml = m.map_or(0, |(_, l)| l - MIN_MATCH);
    out.push(((ll.min(15) as u8) << 4) | if m.is_some() { ml.min(15) as u8 } else { 0 });
    if ll >= 15 {
        put_len(out, ll - 15);
    }
    out.extend_from_slice(lits);
    if let Some((off, _)) = m {
        out.extend_from_slice(&(off as u16).to_le_bytes());
        if ml >= 15 {
            put_len(out, ml - 15);
        }
    }
}

/// Encodes `src` (at most 64 KiB, so that offsets fit 16 bits) as an LZ4
/// block. The result always decodes back to `src`.
pub fn compress(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len() / 2 + 16);
    let n = src.len();
    let mut table = vec![usize::MAX; 1 << HASH_BITS];
    let (mut anchor, mut i) = (0usize, 0usize);
    if n > MF_LIMIT && n <= 1 << 16 {
        let limit = n - MF_LIMIT;
        while i < limit {
            let h = hash(u32_at(src, i));
            let cand = table[h];
            table[h] = i;
            if cand != usize::MAX && i - cand <= 0xFFFF && u32_at(src, cand) == u32_at(src, i) {
                let mut len = MIN_MATCH;
                // The match must end at least LAST_LITERALS before the end.
                let max = n - LAST_LITERALS - i;
                while len < max && src[cand + len] == src[i + len] {
                    len += 1;
                }
                put_sequence(&mut out, &src[anchor..i], Some((i - cand, len)));
                i += len;
                anchor = i;
                continue;
            }
            i += 1;
        }
    }
    put_sequence(&mut out, &src[anchor..], None);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_a_hand_made_block() {
        // "abcd" literal, then a match of 8 from offset 4 ("abcdabcd"),
        // then 5 literal bytes: 4 + 8 + 5 = 17 bytes.
        let block = [0x44, b'a', b'b', b'c', b'd', 0x04, 0x00, 0x50, b'x', b'y', b'z', b'!', b'?'];
        let out = decompress(&block, 17).unwrap();
        assert_eq!(&out, b"abcdabcdabcdxyz!?");
    }

    #[test]
    fn round_trips() {
        let mut data = Vec::new();
        for i in 0..4096u32 {
            data.push(((i * i) >> 5) as u8 ^ (i / 97) as u8);
        }
        for src in [vec![0u8; 4096], data.clone(), b"hello hello hello hello hello".to_vec()] {
            let c = compress(&src);
            assert_eq!(decompress(&c, src.len()).unwrap(), src);
        }
    }

    #[test]
    fn refuses_what_the_kernel_refuses() {
        // Wrong output size, offset past the start, zero offset, truncated.
        let block = [0x44, b'a', b'b', b'c', b'd', 0x04, 0x00, 0x50, b'x', b'y', b'z', b'!', b'?'];
        assert!(decompress(&block, 16).is_none());
        assert!(decompress(&block[..9], 17).is_none());
        assert!(decompress(&[0x44, b'a', b'b', b'c', b'd', 0x09, 0x00, 0x50, 1, 2, 3, 4, 5], 17).is_none());
        assert!(decompress(&[0x44, b'a', b'b', b'c', b'd', 0x00, 0x00, 0x50, 1, 2, 3, 4, 5], 17).is_none());
        assert!(decompress(&[], 0).is_none());
    }
}
