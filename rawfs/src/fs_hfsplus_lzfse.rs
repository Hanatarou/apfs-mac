//! LZVN and LZFSE decoders (the formats of decmpfs types 7, 8, 11 and 12),
//! written from the format as Apple's reference library decodes it. Every
//! length and distance is checked: bad input is an error, never a panic.

use crate::fs_core::{FsError, Result};

fn bad(what: &str) -> FsError {
    FsError::Corrupt(format!("compressed data: {what}"))
}

/// Decodes a raw LZVN stream (ending with the end-of-stream opcode) into
/// `out`, which it extends by at most `max` bytes.
pub fn lzvn(src: &[u8], out: &mut Vec<u8>, max: usize) -> Result<usize> {
    let begin = out.len();
    lzvn_into(src, out, max, begin)
}

const L_SYMBOLS: usize = 20;
const M_SYMBOLS: usize = 20;
const D_SYMBOLS: usize = 64;
const LIT_SYMBOLS: usize = 256;
const L_STATES: usize = 64;
const M_STATES: usize = 64;
const D_STATES: usize = 256;
const LIT_STATES: usize = 1024;
const MATCHES_PER_BLOCK: u32 = 10000;
const LITERALS_PER_BLOCK: u32 = 4 * MATCHES_PER_BLOCK;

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

fn le32(b: &[u8], at: usize) -> Result<u32> {
    let s = b
        .get(at..at + 4)
        .ok_or_else(|| bad("LZFSE header truncated"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn le16(b: &[u8], at: usize) -> Result<u16> {
    let s = b
        .get(at..at + 2)
        .ok_or_else(|| bad("LZFSE header truncated"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn le64(b: &[u8], at: usize) -> Result<u64> {
    Ok(le32(b, at)? as u64 | (le32(b, at + 4)? as u64) << 32)
}

/// A bit stream read backwards from the end of `buf`.
struct Bits<'a> {
    buf: &'a [u8],
    pos: usize,
    accum: u64,
    nbits: i32,
}

impl<'a> Bits<'a> {
    fn new(buf: &'a [u8], n: i32) -> Result<Bits<'a>> {
        let take = if n != 0 { 8 } else { 7 };
        if buf.len() < take {
            return Err(bad("LZFSE stream too short"));
        }
        let pos = buf.len() - take;
        let mut a = [0u8; 8];
        a[..take].copy_from_slice(&buf[pos..]);
        let accum = u64::from_le_bytes(a);
        let nbits = n + if n != 0 { 64 } else { 56 };
        if !(56..64).contains(&nbits) || (accum >> nbits) != 0 {
            return Err(bad("LZFSE stream start"));
        }
        Ok(Bits {
            buf,
            pos,
            accum,
            nbits,
        })
    }

    fn flush(&mut self) -> Result<()> {
        let n = (63 - self.nbits) & !7;
        if n == 0 {
            return Ok(());
        }
        let bytes = (n / 8) as usize;
        if bytes > self.pos {
            return Err(bad("LZFSE stream overrun"));
        }
        self.pos -= bytes;
        let mut a = [0u8; 8];
        a[..bytes].copy_from_slice(&self.buf[self.pos..self.pos + bytes]);
        let incoming = u64::from_le_bytes(a);
        self.accum = (self.accum << n) | incoming;
        self.nbits += n;
        Ok(())
    }

    fn pull(&mut self, n: i32) -> Result<u64> {
        if n < 0 || n > self.nbits {
            return Err(bad("LZFSE stream underrun"));
        }
        self.nbits -= n;
        let r = self.accum >> self.nbits;
        self.accum &= if self.nbits == 0 {
            0
        } else {
            (1u64 << self.nbits) - 1
        };
        Ok(r)
    }
}

#[derive(Clone, Copy, Default)]
struct Entry {
    k: i32,
    symbol: u8,
    delta: i32,
}

#[derive(Clone, Copy, Default)]
struct ValueEntry {
    total: i32,
    value_bits: i32,
    delta: i32,
    base: i32,
}

fn check_freq(freq: &[u16], states: usize) -> Result<()> {
    let sum: usize = freq.iter().map(|&f| f as usize).sum();
    if sum > states {
        return Err(bad("LZFSE frequency table"));
    }
    Ok(())
}

fn clz(x: u32) -> i32 {
    x.leading_zeros() as i32
}

/// The FSE decoding table core: for every state, the symbol, the number of
/// bits to read and the delta, built by `make(sym, k, delta)` (k is the bit
/// count for that state).
fn fse_table<T: Default + Clone>(
    states: usize,
    freq: &[u16],
    mut make: impl FnMut(usize, i32, i32) -> T,
) -> Result<Vec<T>> {
    check_freq(freq, states)?;
    let n_clz = clz(states as u32);
    let mut t = Vec::with_capacity(states);
    for (sym, &f) in freq.iter().enumerate() {
        let f = f as i32;
        if f == 0 {
            continue;
        }
        let k = clz(f as u32) - n_clz;
        let j0 = ((2 * states as i32) >> k) - f;
        for j in 0..f {
            t.push(if j < j0 {
                make(sym, k, ((f + j) << k) - states as i32)
            } else {
                make(sym, k - 1, (j - j0) << (k - 1))
            });
        }
    }
    t.resize(states, T::default());
    Ok(t)
}

fn decoder_table(states: usize, freq: &[u16]) -> Result<Vec<Entry>> {
    fse_table(states, freq, |sym, k, delta| Entry {
        k,
        symbol: sym as u8,
        delta,
    })
}

fn value_table(states: usize, freq: &[u16], extra: &[u8], base: &[i32]) -> Result<Vec<ValueEntry>> {
    fse_table(states, freq, |sym, k, delta| {
        let vb = extra[sym] as i32;
        ValueEntry {
            total: k + vb,
            value_bits: vb,
            delta,
            base: base[sym],
        }
    })
}

fn state(v: i32, states: usize) -> Result<usize> {
    if v < 0 || v as usize >= states {
        return Err(bad("LZFSE state"));
    }
    Ok(v as usize)
}

/// The fields of a compressed block header.
struct Block {
    n_raw: u32,
    n_literals: u32,
    n_matches: u32,
    lit_payload: u32,
    lmd_payload: u32,
    literal_bits: i32,
    literal_state: [u16; 4],
    lmd_bits: i32,
    l_state: u16,
    m_state: u16,
    d_state: u16,
    freq: Vec<u16>,
}

fn freq_value(bits: u32) -> (u16, i32) {
    const NBITS: [i32; 32] = [
        2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3,
        2, 14,
    ];
    const VALUE: [i8; 32] = [
        0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1, 0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0,
        3, 1, -1,
    ];
    let b = (bits & 31) as usize;
    let n = NBITS[b];
    match n {
        8 => (8 + ((bits >> 4) & 0xF) as u16, n),
        14 => (24 + ((bits >> 4) & 0x3FF) as u16, n),
        _ => (VALUE[b] as u16, n),
    }
}

fn header_v2(b: &[u8]) -> Result<(Block, usize)> {
    let v0 = le64(b, 8)?;
    let v1 = le64(b, 16)?;
    let v2 = le64(b, 24)?;
    let field = |v: u64, off: u32, n: u32| -> u32 { ((v >> off) & ((1u64 << n) - 1)) as u32 };
    let header_size = field(v2, 0, 32) as usize;
    if header_size < 32 || header_size > b.len() {
        return Err(bad("LZFSE header size"));
    }
    let mut blk = Block {
        n_raw: le32(b, 4)?,
        n_literals: field(v0, 0, 20),
        lit_payload: field(v0, 20, 20),
        n_matches: field(v0, 40, 20),
        literal_bits: field(v0, 60, 3) as i32 - 7,
        literal_state: [
            field(v1, 0, 10) as u16,
            field(v1, 10, 10) as u16,
            field(v1, 20, 10) as u16,
            field(v1, 30, 10) as u16,
        ],
        lmd_payload: field(v1, 40, 20),
        lmd_bits: field(v1, 60, 3) as i32 - 7,
        l_state: field(v2, 32, 10) as u16,
        m_state: field(v2, 42, 10) as u16,
        d_state: field(v2, 52, 10) as u16,
        freq: vec![0u16; L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + LIT_SYMBOLS],
    };
    let src = &b[32..header_size];
    if !src.is_empty() {
        let mut accum: u32 = 0;
        let mut nbits: i32 = 0;
        let mut at = 0;
        for i in 0..blk.freq.len() {
            while at < src.len() && nbits + 8 <= 32 {
                accum |= (src[at] as u32) << nbits;
                nbits += 8;
                at += 1;
            }
            let (v, n) = freq_value(accum);
            if n > nbits {
                return Err(bad("LZFSE frequency tables"));
            }
            blk.freq[i] = v;
            accum >>= n;
            nbits -= n;
        }
        if nbits >= 8 || at != src.len() {
            return Err(bad("LZFSE frequency tables"));
        }
    }
    Ok((blk, header_size))
}

fn header_v1(b: &[u8]) -> Result<(Block, usize)> {
    const SIZE: usize = 772;
    if b.len() < SIZE {
        return Err(bad("LZFSE header truncated"));
    }
    let mut freq = Vec::with_capacity(L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + LIT_SYMBOLS);
    for i in 0..freq.capacity() {
        freq.push(le16(b, 50 + 2 * i)?);
    }
    Ok((
        Block {
            n_raw: le32(b, 4)?,
            n_literals: le32(b, 12)?,
            n_matches: le32(b, 16)?,
            lit_payload: le32(b, 20)?,
            lmd_payload: le32(b, 24)?,
            literal_bits: le32(b, 28)? as i32,
            literal_state: [le16(b, 32)?, le16(b, 34)?, le16(b, 36)?, le16(b, 38)?],
            lmd_bits: le32(b, 40)? as i32,
            l_state: le16(b, 44)?,
            m_state: le16(b, 46)?,
            d_state: le16(b, 48)?,
            freq,
        },
        SIZE,
    ))
}

fn decode_block(
    blk: &Block,
    block: &[u8],
    hsize: usize,
    out: &mut Vec<u8>,
    begin: usize,
    limit: usize,
) -> Result<()> {
    if blk.n_literals > LITERALS_PER_BLOCK
        || blk.n_matches > MATCHES_PER_BLOCK
        || !blk.n_literals.is_multiple_of(4)
    {
        return Err(bad("LZFSE block counts"));
    }
    let (lf, rest) = blk.freq.split_at(L_SYMBOLS);
    let (mf, rest) = rest.split_at(M_SYMBOLS);
    let (df, litf) = rest.split_at(D_SYMBOLS);
    let lit_table = decoder_table(LIT_STATES, litf)?;
    let l_table = value_table(L_STATES, lf, &L_EXTRA, &L_BASE)?;
    let m_table = value_table(M_STATES, mf, &M_EXTRA, &M_BASE)?;
    let d_table = value_table(D_STATES, df, &D_EXTRA, &D_BASE)?;
    let lit_len = blk.lit_payload as usize;
    let lmd_len = blk.lmd_payload as usize;
    // The reference reads the bit streams backwards from the end of each
    // payload and may load bytes below its start (the header, the literals),
    // so the streams are slices from the start of the block.
    if block.len() < hsize + lit_len + lmd_len {
        return Err(bad("LZFSE payload truncated"));
    }
    // Literals.
    let mut literals = vec![0u8; blk.n_literals as usize];
    {
        let mut bits = Bits::new(&block[..hsize + lit_len], blk.literal_bits)?;
        let mut st = [0usize; 4];
        for (k, s) in st.iter_mut().enumerate() {
            *s = state(blk.literal_state[k] as i32, LIT_STATES)?;
        }
        let mut i = 0;
        while i < literals.len() {
            bits.flush()?;
            for (k, s) in st.iter_mut().enumerate() {
                let e = lit_table[*s];
                literals[i + k] = e.symbol;
                let v = e.delta + bits.pull(e.k)? as i32;
                *s = state(v, LIT_STATES)?;
            }
            i += 4;
        }
    }
    // Literal / match / distance triples.
    let mut bits = Bits::new(&block[..hsize + lit_len + lmd_len], blk.lmd_bits)?;
    let mut ls = state(blk.l_state as i32, L_STATES)?;
    let mut ms = state(blk.m_state as i32, M_STATES)?;
    let mut ds = state(blk.d_state as i32, D_STATES)?;
    let mut lit = 0usize;
    let mut d: i64 = -1;
    let value =
        |table: &[ValueEntry], s: &mut usize, states: usize, bits: &mut Bits| -> Result<i32> {
            let e = table[*s];
            let v = bits.pull(e.total)? as u32;
            *s = state(e.delta + (v >> e.value_bits) as i32, states)?;
            let mask = if e.value_bits == 0 {
                0
            } else {
                (1u32 << e.value_bits) - 1
            };
            Ok(e.base + (v & mask) as i32)
        };
    for _ in 0..blk.n_matches {
        bits.flush()?;
        let l = value(&l_table, &mut ls, L_STATES, &mut bits)? as usize;
        bits.flush()?;
        let m = value(&m_table, &mut ms, M_STATES, &mut bits)? as usize;
        bits.flush()?;
        let nd = value(&d_table, &mut ds, D_STATES, &mut bits)?;
        if nd != 0 {
            d = nd as i64;
        }
        if lit + l > literals.len() {
            return Err(bad("LZFSE literal overrun"));
        }
        if out.len() + l + m > limit {
            return Err(bad("LZFSE output larger than expected"));
        }
        out.extend_from_slice(&literals[lit..lit + l]);
        lit += l;
        if m > 0 {
            if d <= 0 || d as usize > out.len() - begin {
                return Err(bad("LZFSE match distance"));
            }
            let from = out.len() - d as usize;
            for k in 0..m {
                let b = out[from + k];
                out.push(b);
            }
        }
    }
    Ok(())
}

/// Decodes an LZFSE stream (blocks up to `bvx$`) into `out`, which it
/// extends by at most `max` bytes.
pub fn lzfse(src: &[u8], out: &mut Vec<u8>, max: usize) -> Result<usize> {
    let begin = out.len();
    let limit = begin + max;
    let mut at = 0usize;
    loop {
        let magic = le32(src, at)?;
        match magic {
            0x2478_7662 => return Ok(out.len() - begin), // bvx$
            0x2D78_7662 => {
                // bvx-: raw bytes
                let n = le32(src, at + 4)? as usize;
                let data = src
                    .get(at + 8..at + 8 + n)
                    .ok_or_else(|| bad("LZFSE raw block truncated"))?;
                if out.len() + n > limit {
                    return Err(bad("LZFSE output larger than expected"));
                }
                out.extend_from_slice(data);
                at += 8 + n;
            }
            0x6E78_7662 => {
                // bvxn: LZVN
                let n_raw = le32(src, at + 4)? as usize;
                let n_payload = le32(src, at + 8)? as usize;
                let data = src
                    .get(at + 12..at + 12 + n_payload)
                    .ok_or_else(|| bad("LZVN block truncated"))?;
                let before = out.len();
                if before + n_raw > limit {
                    return Err(bad("LZFSE output larger than expected"));
                }
                // The LZVN distances of a block reach back into earlier blocks.
                let got = lzvn_into(data, out, n_raw, begin)?;
                if got != n_raw {
                    return Err(bad("LZVN block size"));
                }
                at += 12 + n_payload;
            }
            0x3178_7662 | 0x3278_7662 => {
                let (blk, hsize) = if magic == 0x3278_7662 {
                    header_v2(&src[at..])?
                } else {
                    header_v1(&src[at..])?
                };
                let block = &src[at..];
                let before = out.len();
                if before + blk.n_raw as usize > limit {
                    return Err(bad("LZFSE output larger than expected"));
                }
                decode_block(&blk, block, hsize, out, begin, before + blk.n_raw as usize)?;
                if out.len() - before != blk.n_raw as usize {
                    return Err(bad("LZFSE block size"));
                }
                at += hsize + blk.lit_payload as usize + blk.lmd_payload as usize;
            }
            _ => return Err(bad("unknown LZFSE block")),
        }
    }
}

/// LZVN into `out`; matches may reach back to `history` in `out`.
fn lzvn_into(src: &[u8], out: &mut Vec<u8>, max: usize, history: usize) -> Result<usize> {
    let begin = out.len();
    let mut i = 0usize;
    let mut d = 0usize;
    let limit = begin + max;
    let byte = |i: usize| -> Result<u8> {
        src.get(i)
            .copied()
            .ok_or_else(|| bad("LZVN stream truncated"))
    };
    loop {
        let op = byte(i)?;
        let (len, l, m, nd): (usize, usize, usize, Option<usize>) = match op {
            0x06 => return Ok(out.len() - begin),
            0x0E | 0x16 => (1, 0, 0, None),
            0x1E | 0x26 | 0x2E | 0x36 | 0x3E | 0x70..=0x7F | 0xD0..=0xDF => {
                return Err(bad("undefined LZVN opcode"));
            }
            0xA0..=0xBF => {
                let w = u16::from_le_bytes([byte(i + 1)?, byte(i + 2)?]) as usize;
                (
                    3,
                    ((op >> 3) & 3) as usize,
                    (((op & 7) as usize) << 2 | (w & 3)) + 3,
                    Some(w >> 2),
                )
            }
            0xE0 => (2, byte(i + 1)? as usize + 16, 0, None),
            0xE1..=0xEF => (1, (op & 0x0F) as usize, 0, None),
            0xF0 => (2, 0, byte(i + 1)? as usize + 16, None),
            0xF1..=0xFF => (1, 0, (op & 0x0F) as usize, None),
            _ if op & 7 == 7 => {
                let w = u16::from_le_bytes([byte(i + 1)?, byte(i + 2)?]) as usize;
                (3, (op >> 6) as usize, ((op >> 3) & 7) as usize + 3, Some(w))
            }
            _ if op & 7 == 6 => (1, (op >> 6) as usize, ((op >> 3) & 7) as usize + 3, None),
            _ => {
                let dd = ((op & 7) as usize) << 8 | byte(i + 1)? as usize;
                (
                    2,
                    (op >> 6) as usize,
                    ((op >> 3) & 7) as usize + 3,
                    Some(dd),
                )
            }
        };
        i += len;
        if out.len() + l + m > limit {
            return Err(bad("LZVN output larger than expected"));
        }
        if l > 0 {
            let lit = src
                .get(i..i + l)
                .ok_or_else(|| bad("LZVN literal truncated"))?;
            out.extend_from_slice(lit);
            i += l;
        }
        if let Some(nd) = nd {
            d = nd;
        }
        if m > 0 {
            if d == 0 || d > out.len() - history {
                return Err(bad("LZVN match distance"));
            }
            let from = out.len() - d;
            for k in 0..m {
                let b = out[from + k];
                out.push(b);
            }
        }
    }
}
