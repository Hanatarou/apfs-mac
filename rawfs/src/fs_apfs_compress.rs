//! Transparent compression of APFS files (decmpfs): the header kept in the
//! `com.apple.decmpfs` attribute, data inline in that attribute or in 64 KiB
//! chunks of the resource fork, and the zlib, LZVN, LZFSE and stored
//! variants. LZBITMAP lives in `fs_apfs_zbm.rs`. The LZVN and LZFSE decoders follow Apple's reference
//! implementation (BSD-3-Clause, github.com/lzfse/lzfse), rewritten in safe
//! Rust; every length is checked against the output size the file declares.

use crate::fs_core::{FsError, Result};

/// Size of a decompressed chunk of the resource fork variants.
pub(crate) const CHUNK: u64 = 0x10000;

/// decmpfs algorithm numbers.
pub(crate) const ZLIB_ATTR: u32 = 3;
pub(crate) const ZLIB_RSRC: u32 = 4;
pub(crate) const LZVN_ATTR: u32 = 7;
pub(crate) const LZVN_RSRC: u32 = 8;
pub(crate) const PLAIN_ATTR: u32 = 9;
pub(crate) const PLAIN_RSRC: u32 = 10;
pub(crate) const LZFSE_ATTR: u32 = 11;
pub(crate) const LZFSE_RSRC: u32 = 12;
pub(crate) const LZBITMAP_ATTR: u32 = 13;
pub(crate) const LZBITMAP_RSRC: u32 = 14;

fn bad(what: &str) -> FsError {
    FsError::Corrupt(format!("compressed file: {what}"))
}

/// The decmpfs header: (algorithm, uncompressed size).
pub(crate) fn header(attr: &[u8]) -> Result<(u32, u64)> {
    if attr.len() < 16 || &attr[0..4] != b"fpmc" {
        return Err(bad("bad decmpfs header"));
    }
    let algo = u32::from_le_bytes([attr[4], attr[5], attr[6], attr[7]]);
    let mut s = [0u8; 8];
    s.copy_from_slice(&attr[8..16]);
    Ok((algo, u64::from_le_bytes(s)))
}

/// Whether this build decodes the algorithm.
pub(crate) fn supported(algo: u32) -> Result<()> {
    match algo {
        ZLIB_ATTR | ZLIB_RSRC | LZVN_ATTR | LZVN_RSRC | PLAIN_ATTR | PLAIN_RSRC | LZFSE_ATTR
        | LZFSE_RSRC | LZBITMAP_ATTR | LZBITMAP_RSRC => Ok(()),
        n => Err(FsError::Unsupported(format!(
            "compressed file of unknown decmpfs type {n}"
        ))),
    }
}

/// Whether the data of the algorithm lives in the resource fork.
pub(crate) fn in_rsrc(algo: u32) -> bool {
    algo.is_multiple_of(2)
}

/// Decodes one chunk (`raw` is its stored form) into at most `want` bytes.
pub(crate) fn decode_chunk(algo: u32, raw: &[u8], want: usize) -> Result<Vec<u8>> {
    let first = *raw.first().ok_or_else(|| bad("empty chunk"))?;
    let out = match algo {
        ZLIB_ATTR | ZLIB_RSRC => {
            if first == 0x78 {
                miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(raw, want)
                    .map_err(|_| bad("zlib data does not decode"))?
            } else if first & 0x0f == 0x0f {
                raw[1..].to_vec()
            } else {
                return Err(bad("zlib chunk of unknown kind"));
            }
        }
        LZVN_ATTR | LZVN_RSRC => {
            if first == 0x06 {
                raw[1..].to_vec()
            } else {
                let mut out = Vec::with_capacity(want);
                lzvn_decode(raw, &mut out, want)?;
                out
            }
        }
        LZFSE_ATTR | LZFSE_RSRC => {
            if first == 0x62 {
                lzfse_decode(raw, want)?
            } else {
                raw[1..].to_vec()
            }
        }
        LZBITMAP_ATTR | LZBITMAP_RSRC => {
            if first == 0x5a {
                super::zbm::decode(raw, want)?
            } else if first & 0x0f == 0x0f {
                raw[1..].to_vec()
            } else {
                return Err(bad("LZBITMAP chunk of unknown kind"));
            }
        }
        PLAIN_ATTR | PLAIN_RSRC => raw[1..].to_vec(),
        _ => return Err(supported(algo).err().unwrap_or_else(|| bad("unknown type"))),
    };
    if out.len() > want {
        return Err(bad("chunk decodes to more than the file holds"));
    }
    Ok(out)
}

/// The (offset, length) of chunk `index` inside the resource fork, which
/// `read` reads (offset, buffer) from.
pub(crate) fn rsrc_chunk(
    algo: u32,
    index: u64,
    rsrc_len: u64,
    read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<(u64, u64)> {
    let (off, len) = match algo {
        LZVN_RSRC | LZFSE_RSRC | LZBITMAP_RSRC => {
            // A table of little-endian offsets: one per chunk plus the end.
            let mut b = [0u8; 8];
            read(index * 4, &mut b)?;
            let a = u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
            let e = u64::from(u32::from_le_bytes([b[4], b[5], b[6], b[7]]));
            (
                a,
                e.checked_sub(a)
                    .ok_or_else(|| bad("chunk table out of order"))?,
            )
        }
        _ => {
            // Resource fork header (big endian), then at data_offs a 4 byte
            // length, a count and (offset, size) pairs relative to data_offs+4.
            let mut h = [0u8; 16];
            read(0, &mut h)?;
            let data_offs = u64::from(u32::from_be_bytes([h[0], h[1], h[2], h[3]]));
            let mut e = [0u8; 8];
            read(data_offs + 4 + 4 + index * 8, &mut e)?;
            let a = u64::from(u32::from_le_bytes([e[0], e[1], e[2], e[3]]));
            let l = u64::from(u32::from_le_bytes([e[4], e[5], e[6], e[7]]));
            (data_offs + 4 + a, l)
        }
    };
    if len == 0 || len > 2 * CHUNK + 64 || off.checked_add(len).is_none_or(|end| end > rsrc_len) {
        return Err(bad("chunk outside the resource fork"));
    }
    Ok((off, len))
}

// ======================= LZVN =======================

/// Decodes an LZVN stream, appending at most `limit` bytes to `out`.
/// Matches may refer to anything already in `out`.
pub(crate) fn lzvn_decode(src: &[u8], out: &mut Vec<u8>, limit: usize) -> Result<()> {
    let end = out.len().saturating_add(limit);
    let mut p = 0usize;
    let mut d = 0usize;
    let byte = |i: usize| -> Result<u8> {
        src.get(i)
            .copied()
            .ok_or_else(|| bad("LZVN data truncated"))
    };
    loop {
        let opc = byte(p)?;
        let (op_len, lit, mlen, dist): (usize, usize, usize, Option<usize>);
        match opc {
            0x06 => return Ok(()), // end of stream
            0x0e | 0x16 => {
                p += 1;
                continue;
            }
            0xe0 => {
                op_len = 2;
                lit = usize::from(byte(p + 1)?) + 16;
                mlen = 0;
                dist = None;
            }
            0xe1..=0xef => {
                op_len = 1;
                lit = usize::from(opc & 0x0f);
                mlen = 0;
                dist = None;
            }
            0xf0 => {
                op_len = 2;
                lit = 0;
                mlen = usize::from(byte(p + 1)?) + 16;
                dist = None;
            }
            0xf1..=0xff => {
                op_len = 1;
                lit = 0;
                mlen = usize::from(opc & 0x0f);
                dist = None;
            }
            0xa0..=0xbf => {
                op_len = 3;
                lit = usize::from((opc >> 3) & 3);
                let w = u16::from_le_bytes([byte(p + 1)?, byte(p + 2)?]);
                mlen = ((usize::from(opc & 7) << 2) | usize::from(w & 3)) + 3;
                dist = Some(usize::from(w >> 2));
            }
            _ => {
                let row = opc >> 3;
                let col = opc & 7;
                let undefined =
                    matches!(row, 14 | 15 | 26 | 27) || (col == 6 && (3..=7).contains(&row));
                if undefined {
                    return Err(bad("undefined LZVN opcode"));
                }
                lit = usize::from(opc >> 6);
                mlen = usize::from((opc >> 3) & 7) + 3;
                match col {
                    7 => {
                        op_len = 3;
                        dist = Some(usize::from(u16::from_le_bytes([
                            byte(p + 1)?,
                            byte(p + 2)?,
                        ])));
                    }
                    6 => {
                        op_len = 1;
                        dist = None; // previous distance
                    }
                    _ => {
                        op_len = 2;
                        dist = Some((usize::from(col) << 8) | usize::from(byte(p + 1)?));
                    }
                }
            }
        }
        p += op_len;
        if lit > 0 {
            let s = src
                .get(p..p + lit)
                .ok_or_else(|| bad("LZVN literal truncated"))?;
            if out.len() + lit > end {
                return Err(bad("LZVN output overflows the chunk"));
            }
            out.extend_from_slice(s);
            p += lit;
        }
        if let Some(nd) = dist {
            d = nd;
        }
        if mlen > 0 {
            if d == 0 || d > out.len() {
                return Err(bad("LZVN match distance out of range"));
            }
            if out.len() + mlen > end {
                return Err(bad("LZVN output overflows the chunk"));
            }
            for _ in 0..mlen {
                let b = out[out.len() - d];
                out.push(b);
            }
        }
    }
}

// ======================= LZFSE =======================

const L_SYMBOLS: usize = 20;
const M_SYMBOLS: usize = 20;
const D_SYMBOLS: usize = 64;
const LIT_SYMBOLS: usize = 256;
const L_STATES: usize = 64;
const M_STATES: usize = 64;
const D_STATES: usize = 256;
const LIT_STATES: usize = 1024;

const L_EXTRA: [u8; L_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const L_BASE: [i32; L_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60,
];
const M_EXTRA: [u8; M_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
const M_BASE: [i32; M_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312,
];
const D_EXTRA: [u8; D_SYMBOLS] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
    8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14, 14,
    14, 14, 15, 15, 15, 15,
];
const D_BASE: [i32; D_SYMBOLS] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188, 220,
    252, 316, 380, 444, 508, 636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092,
    5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476, 24572, 28668, 32764, 40956, 49148,
    57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604, 229372,
];

/// Backward bit stream of the FSE payloads (64-bit accumulator).
struct BitIn<'a> {
    buf: &'a [u8],
    /// Bytes of `buf` not consumed yet (consumed from the end).
    pos: usize,
    accum: u64,
    nbits: i32,
}

impl<'a> BitIn<'a> {
    fn new(buf: &'a [u8], n: i32) -> Result<Self> {
        let mut s = BitIn {
            buf,
            pos: buf.len(),
            accum: 0,
            nbits: 0,
        };
        let take = if n != 0 { 8 } else { 7 };
        if !(-7..=0).contains(&n) || s.pos < take {
            return Err(bad("LZFSE bit stream too short"));
        }
        s.pos -= take;
        let mut v = [0u8; 8];
        v[..take].copy_from_slice(&buf[s.pos..s.pos + take]);
        s.accum = u64::from_le_bytes(v);
        s.nbits = n + if n != 0 { 64 } else { 56 };
        if s.nbits < 56 || s.nbits >= 64 || (s.accum >> s.nbits) != 0 {
            return Err(bad("LZFSE bit stream header"));
        }
        Ok(s)
    }

    fn flush(&mut self) -> Result<()> {
        let nbits = (63 - self.nbits) & !7;
        let nbytes = (nbits >> 3) as usize;
        if nbytes == 0 {
            return Ok(());
        }
        if self.pos < nbytes {
            return Err(bad("LZFSE bit stream exhausted"));
        }
        self.pos -= nbytes;
        let mut v = [0u8; 8];
        let avail = (self.buf.len() - self.pos).min(8);
        v[..avail].copy_from_slice(&self.buf[self.pos..self.pos + avail]);
        let incoming = u64::from_le_bytes(v) & ((1u64 << nbits) - 1);
        self.accum = (self.accum << nbits) | incoming;
        self.nbits += nbits;
        Ok(())
    }

    fn pull(&mut self, n: i32) -> Result<u64> {
        if n < 0 || n > self.nbits {
            return Err(bad("LZFSE bit stream underflow"));
        }
        self.nbits -= n;
        let r = if self.nbits >= 64 {
            0
        } else {
            self.accum >> self.nbits
        };
        self.accum &= if self.nbits >= 64 {
            u64::MAX
        } else {
            (1u64 << self.nbits) - 1
        };
        Ok(r)
    }
}

#[derive(Clone, Copy, Default)]
struct Dec {
    k: i32,
    symbol: u8,
    delta: i32,
}

#[derive(Clone, Copy, Default)]
struct ValDec {
    total_bits: i32,
    value_bits: i32,
    delta: i32,
    vbase: i32,
}

fn clz32(x: u32) -> i32 {
    x.leading_zeros() as i32
}

fn check_freq(freq: &[u16], nstates: usize) -> Result<()> {
    let sum: usize = freq.iter().map(|&f| usize::from(f)).sum();
    if sum > nstates {
        return Err(bad("LZFSE frequency table overflows its states"));
    }
    Ok(())
}

fn decoder_table(nstates: usize, freq: &[u16]) -> Result<Vec<Dec>> {
    check_freq(freq, nstates)?;
    let n_clz = clz32(nstates as u32);
    let mut t = vec![Dec::default(); nstates];
    let mut at = 0usize;
    for (i, &f) in freq.iter().enumerate() {
        let f = i32::from(f);
        if f == 0 {
            continue;
        }
        let k = clz32(f as u32) - n_clz;
        let j0 = ((2 * nstates as i32) >> k) - f;
        for j in 0..f {
            t[at] = if j < j0 {
                Dec {
                    k,
                    symbol: i as u8,
                    delta: ((f + j) << k) - nstates as i32,
                }
            } else {
                Dec {
                    k: k - 1,
                    symbol: i as u8,
                    delta: (j - j0) << (k - 1),
                }
            };
            at += 1;
        }
    }
    Ok(t)
}

fn value_table(nstates: usize, freq: &[u16], extra: &[u8], base: &[i32]) -> Result<Vec<ValDec>> {
    check_freq(freq, nstates)?;
    let n_clz = clz32(nstates as u32);
    let mut t = vec![ValDec::default(); nstates];
    let mut at = 0usize;
    for (i, &f) in freq.iter().enumerate() {
        let f = i32::from(f);
        if f == 0 {
            continue;
        }
        let k = clz32(f as u32) - n_clz;
        let j0 = ((2 * nstates as i32) >> k) - f;
        let vb = i32::from(extra[i]);
        for j in 0..f {
            t[at] = if j < j0 {
                ValDec {
                    total_bits: k + vb,
                    value_bits: vb,
                    delta: ((f + j) << k) - nstates as i32,
                    vbase: base[i],
                }
            } else {
                ValDec {
                    total_bits: k - 1 + vb,
                    value_bits: vb,
                    delta: (j - j0) << (k - 1),
                    vbase: base[i],
                }
            };
            at += 1;
        }
    }
    Ok(t)
}

fn fse_decode(state: &mut usize, t: &[Dec], s: &mut BitIn<'_>) -> Result<u8> {
    let e = *t
        .get(*state)
        .ok_or_else(|| bad("LZFSE state out of range"))?;
    let next = e.delta + s.pull(e.k)? as i32;
    if next < 0 || next as usize >= t.len() {
        return Err(bad("LZFSE state out of range"));
    }
    *state = next as usize;
    Ok(e.symbol)
}

fn fse_value(state: &mut usize, t: &[ValDec], s: &mut BitIn<'_>) -> Result<i32> {
    let e = *t
        .get(*state)
        .ok_or_else(|| bad("LZFSE state out of range"))?;
    let bits = s.pull(e.total_bits)? as u32;
    let next = e.delta + (bits >> e.value_bits) as i32;
    if next < 0 || next as usize >= t.len() {
        return Err(bad("LZFSE state out of range"));
    }
    *state = next as usize;
    Ok(e.vbase + (bits & ((1u32 << e.value_bits) - 1)) as i32)
}

fn freq_value(bits: u32) -> (u16, i32) {
    const NBITS: [i32; 32] = [
        2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3,
        2, 14,
    ];
    const VALUE: [u16; 32] = [
        0, 2, 1, 4, 0, 3, 1, 0, 0, 2, 1, 5, 0, 3, 1, 0, 0, 2, 1, 6, 0, 3, 1, 0, 0, 2, 1, 7, 0, 3,
        1, 0,
    ];
    let b = (bits & 31) as usize;
    let n = NBITS[b];
    match n {
        8 => (8 + ((bits >> 4) & 0xf) as u16, n),
        14 => (24 + ((bits >> 4) & 0x3ff) as u16, n),
        _ => (VALUE[b], n),
    }
}

struct BlockHeader {
    n_literals: usize,
    n_matches: usize,
    lit_bytes: usize,
    lmd_bytes: usize,
    literal_bits: i32,
    lit_state: [usize; 4],
    lmd_bits: i32,
    l_state: usize,
    m_state: usize,
    d_state: usize,
    freq: Vec<u16>,
}

fn rd32(b: &[u8], o: usize) -> Result<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| bad("LZFSE block truncated"))
}

fn field(v: u64, off: u32, n: u32) -> u64 {
    (v >> off) & ((1u64 << n) - 1)
}

/// Parses a v1 or v2 compressed block header at `src[p..]`; returns it and
/// its size.
fn block_header(src: &[u8], p: usize, v2: bool) -> Result<(BlockHeader, usize)> {
    let total = L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + LIT_SYMBOLS;
    if !v2 {
        // magic, n_raw, n_payload, n_literals, n_matches, lit bytes, lmd bytes,
        // literal_bits(i32), 4 x u16, lmd_bits(i32), 3 x u16, then u16 freqs.
        let size = 4 * 7 + 4 + 8 + 4 + 6 + 2 * total;
        let b = src
            .get(p..p + size)
            .ok_or_else(|| bad("LZFSE block truncated"))?;
        let u16at = |o: usize| usize::from(u16::from_le_bytes([b[o], b[o + 1]]));
        let h = BlockHeader {
            n_literals: rd32(b, 12)? as usize,
            n_matches: rd32(b, 16)? as usize,
            lit_bytes: rd32(b, 20)? as usize,
            lmd_bytes: rd32(b, 24)? as usize,
            literal_bits: rd32(b, 28)? as i32,
            lit_state: [u16at(32), u16at(34), u16at(36), u16at(38)],
            lmd_bits: rd32(b, 40)? as i32,
            l_state: u16at(44),
            m_state: u16at(46),
            d_state: u16at(48),
            freq: (0..total).map(|i| u16at(50 + 2 * i) as u16).collect(),
        };
        return Ok((h, size));
    }
    let b = src
        .get(p..p + 32)
        .ok_or_else(|| bad("LZFSE block truncated"))?;
    let q = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]));
    let (v0, v1, v2f) = (q(8), q(16), q(24));
    let header_size = field(v2f, 0, 32) as usize;
    if header_size < 32 {
        return Err(bad("LZFSE header size"));
    }
    let hb = src
        .get(p..p + header_size)
        .ok_or_else(|| bad("LZFSE block truncated"))?;
    let mut freq = vec![0u16; total];
    if header_size > 32 {
        let mut accum: u32 = 0;
        let mut nbits: i32 = 0;
        let mut at = 32usize;
        for f in freq.iter_mut() {
            while at < header_size && nbits + 8 <= 32 {
                accum |= u32::from(hb[at]) << nbits;
                nbits += 8;
                at += 1;
            }
            let (v, n) = freq_value(accum);
            if n > nbits {
                return Err(bad("LZFSE frequency table truncated"));
            }
            *f = v;
            accum >>= n;
            nbits -= n;
        }
        if nbits >= 8 || at != header_size {
            return Err(bad("LZFSE frequency table size"));
        }
    }
    let h = BlockHeader {
        n_literals: field(v0, 0, 20) as usize,
        lit_bytes: field(v0, 20, 20) as usize,
        n_matches: field(v0, 40, 20) as usize,
        literal_bits: field(v0, 60, 3) as i32 - 7,
        lit_state: [
            field(v1, 0, 10) as usize,
            field(v1, 10, 10) as usize,
            field(v1, 20, 10) as usize,
            field(v1, 30, 10) as usize,
        ],
        lmd_bytes: field(v1, 40, 20) as usize,
        lmd_bits: field(v1, 60, 3) as i32 - 7,
        l_state: field(v2f, 32, 10) as usize,
        m_state: field(v2f, 42, 10) as usize,
        d_state: field(v2f, 52, 10) as usize,
        freq,
    };
    Ok((h, header_size))
}

/// Decodes an LZFSE stream (any mix of its block kinds) of at most `limit`
/// output bytes.
pub(crate) fn lzfse_decode(src: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(limit.min(1 << 20));
    let mut p = 0usize;
    loop {
        let magic = rd32(src, p)?;
        match magic {
            0x2478_7662 => return Ok(out), // bvx$
            0x2d78_7662 => {
                // bvx-: stored
                let n = rd32(src, p + 4)? as usize;
                let d = src
                    .get(p + 8..p + 8 + n)
                    .ok_or_else(|| bad("LZFSE stored block truncated"))?;
                if out.len() + n > limit {
                    return Err(bad("LZFSE output overflows the chunk"));
                }
                out.extend_from_slice(d);
                p += 8 + n;
            }
            0x6e78_7662 => {
                // bvxn: LZVN block
                let n_raw = rd32(src, p + 4)? as usize;
                let n_payload = rd32(src, p + 8)? as usize;
                let payload = src
                    .get(p + 12..p + 12 + n_payload)
                    .ok_or_else(|| bad("LZFSE LZVN block truncated"))?;
                if out.len() + n_raw > limit {
                    return Err(bad("LZFSE output overflows the chunk"));
                }
                let before = out.len();
                lzvn_decode(payload, &mut out, n_raw)?;
                if out.len() - before != n_raw {
                    return Err(bad("LZFSE LZVN block size"));
                }
                p += 12 + n_payload;
            }
            0x3178_7662 | 0x3278_7662 => {
                let n_raw = rd32(src, p + 4)? as usize;
                let (h, hsize) = block_header(src, p, magic == 0x3278_7662)?;
                if out.len() + n_raw > limit {
                    return Err(bad("LZFSE output overflows the chunk"));
                }
                p += hsize;
                // The literal stream is read backwards and may look at bytes
                // before its start (they are masked off), as the reference does.
                let lit_src = src
                    .get(..p + h.lit_bytes)
                    .ok_or_else(|| bad("LZFSE literals truncated"))?;
                let lmd_src = src
                    .get(p + h.lit_bytes..p + h.lit_bytes + h.lmd_bytes)
                    .ok_or_else(|| bad("LZFSE matches truncated"))?;
                decode_block(&h, lit_src, lmd_src, &mut out, n_raw)?;
                p += h.lit_bytes + h.lmd_bytes;
            }
            _ => return Err(bad("unknown LZFSE block")),
        }
    }
}

fn decode_block(
    h: &BlockHeader,
    lit_src: &[u8],
    lmd_src: &[u8],
    out: &mut Vec<u8>,
    n_raw: usize,
) -> Result<()> {
    let (lf, rest) = h.freq.split_at(L_SYMBOLS);
    let (mf, rest) = rest.split_at(M_SYMBOLS);
    let (df, litf) = rest.split_at(D_SYMBOLS);
    if !h.n_literals.is_multiple_of(4) || h.n_literals > 4 * 10000 + 64 || h.n_matches > 100_000 {
        return Err(bad("LZFSE block counts"));
    }
    if h.lit_state.iter().any(|&s| s >= LIT_STATES)
        || h.l_state >= L_STATES
        || h.m_state >= M_STATES
        || h.d_state >= D_STATES
    {
        return Err(bad("LZFSE initial states"));
    }
    let lit_t = decoder_table(LIT_STATES, litf)?;
    let l_t = value_table(L_STATES, lf, &L_EXTRA, &L_BASE)?;
    let m_t = value_table(M_STATES, mf, &M_EXTRA, &M_BASE)?;
    let d_t = value_table(D_STATES, df, &D_EXTRA, &D_BASE)?;

    let mut literals = vec![0u8; h.n_literals];
    let mut ins = BitIn::new(lit_src, h.literal_bits)?;
    let mut st = h.lit_state;
    for i in (0..h.n_literals).step_by(4) {
        ins.flush()?;
        for (j, s) in st.iter_mut().enumerate() {
            literals[i + j] = fse_decode(s, &lit_t, &mut ins)?;
        }
    }

    let start = out.len();
    let mut lm = BitIn::new(lmd_src, h.lmd_bits)?;
    let (mut ls, mut ms, mut ds) = (h.l_state, h.m_state, h.d_state);
    let mut lit = 0usize;
    let mut d: i64 = -1;
    for _ in 0..h.n_matches {
        lm.flush()?;
        let l = fse_value(&mut ls, &l_t, &mut lm)? as usize;
        let m = fse_value(&mut ms, &m_t, &mut lm)? as usize;
        let nd = fse_value(&mut ds, &d_t, &mut lm)?;
        if nd != 0 {
            d = i64::from(nd);
        }
        if lit + l > literals.len() {
            return Err(bad("LZFSE literal run past the literals"));
        }
        if out.len() - start + l + m > n_raw {
            return Err(bad("LZFSE block output overflow"));
        }
        out.extend_from_slice(&literals[lit..lit + l]);
        lit += l;
        if m > 0 {
            if d <= 0 || d as usize > out.len() {
                return Err(bad("LZFSE match distance out of range"));
            }
            let d = d as usize;
            for _ in 0..m {
                let b = out[out.len() - d];
                out.push(b);
            }
        }
    }
    if out.len() - start != n_raw {
        return Err(bad("LZFSE block size mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzvn_literals_and_matches() {
        // small literal "abc" (0xe3), then sml_d L=0 M=3 D=3 (0x00 0x03),
        // then end of stream.
        let src = [
            0xe3, b'a', b'b', b'c', 0x00, 0x03, 0x06, 0, 0, 0, 0, 0, 0, 0,
        ];
        let mut out = Vec::new();
        lzvn_decode(&src, &mut out, 100).unwrap();
        assert_eq!(out, b"abcabc");
        // a match before any output is refused
        let mut out = Vec::new();
        assert!(lzvn_decode(&[0x00, 0x05, 0x06], &mut out, 100).is_err());
    }

    #[test]
    fn lzfse_stored_block() {
        let mut s = b"bvx-".to_vec();
        s.extend_from_slice(&5u32.to_le_bytes());
        s.extend_from_slice(b"hello");
        s.extend_from_slice(b"bvx$");
        assert_eq!(lzfse_decode(&s, 5).unwrap(), b"hello");
        assert!(lzfse_decode(&s, 4).is_err());
    }
}
