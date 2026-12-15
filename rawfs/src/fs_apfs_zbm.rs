//! LZBITMAP ("ZBM"), the newest decmpfs algorithm (types 13 and 14).
//!
//! A stream is the magic `ZBM\x09` followed by chunks of at most 32 KiB of
//! output. Each chunk has a six byte header (length, output length), is
//! stored as is when its length is the output length plus the header, and
//! otherwise holds three metadata areas, a data area and, in its last 17
//! bytes, twelve 10-bit "bitmaps". Output is produced eight bytes at a time:
//! a set bit in the bitmap takes the next literal byte from the data area, a
//! clear bit copies the byte one `period` back. Written from the description
//! of the format by its reverse engineers (libzbitmap, MIT/GPL dual
//! licence), checked against that decoder with differential tests.

use crate::fs_core::{FsError, Result};

const MAGIC: &[u8; 4] = b"ZBM\x09";
const MAX_CHUNK_OUT: usize = 0x8000;
const CHUNK_HDR: usize = 6;
const CMP_HDR: usize = 15;
const BITMAPS: usize = 12;
const BITMAP_BYTES: usize = 17;

fn bad(what: &str) -> FsError {
    FsError::Corrupt(format!("compressed file: LZBITMAP {what}"))
}

fn u24(b: &[u8], at: usize) -> usize {
    usize::from(b[at]) | usize::from(b[at + 1]) << 8 | usize::from(b[at + 2]) << 16
}

/// A position in a run of nibbles (low nibble first).
struct Nibbles {
    at: usize,
    high: bool,
}

impl Nibbles {
    fn read(&mut self, chunk: &[u8]) -> Result<u8> {
        let b = *chunk
            .get(self.at)
            .ok_or_else(|| bad("metadata truncated"))?;
        Ok(if self.high {
            self.high = false;
            self.at += 1;
            b >> 4
        } else {
            self.high = true;
            b & 15
        })
    }
    fn rewind(&mut self) {
        if self.high {
            self.high = false;
        } else {
            self.high = true;
            self.at -= 1;
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Bitmap {
    bits: u8,
    period_bytes: u8,
}

/// Decodes a whole stream; `max` bounds the output.
pub(crate) fn decode(src: &[u8], max: usize) -> Result<Vec<u8>> {
    if src.len() < 4 || &src[..4] != MAGIC {
        return Err(bad("stream has no magic number"));
    }
    let mut out: Vec<u8> = Vec::new();
    let mut at = 4usize;
    loop {
        let hdr = src
            .get(at..at + CHUNK_HDR)
            .ok_or_else(|| bad("chunk header truncated"))?;
        let len = u24(hdr, 0);
        let want = u24(hdr, 3);
        if len < CHUNK_HDR || at + len > src.len() {
            return Err(bad("chunk longer than the stream"));
        }
        if want > MAX_CHUNK_OUT {
            return Err(bad("chunk output too large"));
        }
        if out.len() + want > max {
            return Err(bad("output larger than the file"));
        }
        let chunk = &src[at..at + len];
        if want == 0 {
            return Ok(out);
        }
        if len == want + CHUNK_HDR {
            out.extend_from_slice(&chunk[CHUNK_HDR..]);
        } else {
            chunk_decode(chunk, want, &mut out)?;
        }
        at += len;
    }
}

fn chunk_decode(chunk: &[u8], want: usize, out: &mut Vec<u8>) -> Result<()> {
    if chunk.len() < CMP_HDR.max(BITMAP_BYTES) {
        return Err(bad("chunk too short"));
    }
    let off = |i: usize| u24(chunk, CHUNK_HDR + 3 * i);
    let (o1, o2, o3) = (off(0), off(1), off(2));
    if o1 >= chunk.len() || o2 >= chunk.len() || o3 >= chunk.len() {
        return Err(bad("metadata offset outside the chunk"));
    }
    // The twelve bitmaps: 8 bits and 2 period-size bits each, bit by bit.
    let mut maps = [Bitmap::default(); BITMAPS];
    let table = &chunk[chunk.len() - BITMAP_BYTES..];
    let bit = |i: usize| (table.get(i / 8).copied().unwrap_or(0) >> (i % 8)) & 1;
    for (k, m) in maps.iter_mut().enumerate() {
        let base = k * 10;
        m.bits = (0..8).fold(0u8, |a, i| a | bit(base + i) << i);
        m.period_bytes = bit(base + 8) | bit(base + 9) << 1;
        if m.period_bytes > 2 {
            return Err(bad("bitmap with a longer period field"));
        }
    }
    let prewritten = out.len();
    let target = prewritten + want;
    let end = chunk.len();
    let (mut data, mut meta1, mut meta2) = (CMP_HDR, o1, o2);
    let mut nib = Nibbles {
        at: o3,
        high: false,
    };
    let mut period = 8usize;
    let apply = |bm: Bitmap,
                 out: &mut Vec<u8>,
                 data: &mut usize,
                 meta1: &mut usize,
                 period: &mut usize|
     -> Result<()> {
        if bm.period_bytes > 0 {
            *period = 0;
            for i in 0..usize::from(bm.period_bytes) {
                if *meta1 >= end {
                    return Err(bad("period outside the chunk"));
                }
                *period |= usize::from(chunk[*meta1]) << (8 * i);
                *meta1 += 1;
            }
        }
        if *period == 0 {
            return Err(bad("zero repetition period"));
        }
        for i in 0..8 {
            if out.len() == target {
                break;
            }
            if bm.bits & (1 << i) != 0 {
                if *data >= end {
                    return Err(bad("literal data outside the chunk"));
                }
                out.push(chunk[*data]);
                *data += 1;
            } else {
                if out.len() < *period {
                    return Err(bad("copy from before the start"));
                }
                out.push(out[out.len() - *period]);
            }
        }
        Ok(())
    };
    while out.len() < target {
        let num = nib.read(chunk)?;
        // How often the bitmap runs: once, or a counted repetition.
        let repeat = if target - out.len() <= 8 {
            1
        } else {
            let n = nib.read(chunk)?;
            if n != 0xf {
                nib.rewind();
                1
            } else {
                let mut total = 4usize;
                loop {
                    let n = nib.read(chunk)?;
                    total += usize::from(n);
                    if n != 0xf {
                        break;
                    }
                }
                total
            }
        };
        for _ in 0..repeat {
            let bm = match num {
                0xf => return Err(bad("bitmap number 15 is not a bitmap")),
                3..=14 => maps[usize::from(num) - 3],
                _ => {
                    if meta2 >= end {
                        return Err(bad("bitmap outside the chunk"));
                    }
                    meta2 += 1;
                    Bitmap {
                        bits: chunk[meta2 - 1],
                        period_bytes: num,
                    }
                }
            };
            apply(bm, out, &mut data, &mut meta1, &mut period)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text() -> Vec<u8> {
        b"The quick brown fox jumps over the lazy dog. ".repeat(3000)[..70000].to_vec()
    }

    /// Streams made by the libzbitmap compressor (data in tests/data).
    #[test]
    fn decodes_streams_of_the_reference_compressor() {
        let zeros = include_bytes!("../tests/data/zbm_zeros.zbm");
        assert_eq!(decode(zeros, 100_000).unwrap(), vec![0u8; 100_000]);
        let t = include_bytes!("../tests/data/zbm_text.zbm");
        assert_eq!(decode(t, 70_000).unwrap(), text());
        let p3 = include_bytes!("../tests/data/zbm_period3.zbm");
        assert_eq!(decode(p3, 60_000).unwrap(), [1u8, 2, 3].repeat(20_000));
        let p300 = include_bytes!("../tests/data/zbm_period300.zbm");
        let pat = include_bytes!("../tests/data/zbm_period300.pattern");
        assert_eq!(decode(p300, 60_000).unwrap(), pat.repeat(200));
    }

    /// Through the decmpfs chunk entry point, as the readers call it.
    #[test]
    fn chunk_entry_point_handles_both_forms() {
        use super::super::compress::{LZBITMAP_ATTR, LZBITMAP_RSRC, decode_chunk, supported};
        assert!(supported(LZBITMAP_ATTR).is_ok() && supported(LZBITMAP_RSRC).is_ok());
        let t = include_bytes!("../tests/data/zbm_text.zbm");
        assert_eq!(decode_chunk(LZBITMAP_RSRC, t, 70_000).unwrap(), text());
        // stored: a marker byte with 0xf in the low nibble, then the data
        let mut raw = vec![0x0f];
        raw.extend_from_slice(b"stored bytes");
        assert_eq!(
            decode_chunk(LZBITMAP_ATTR, &raw, 100).unwrap(),
            b"stored bytes"
        );
        assert!(decode_chunk(LZBITMAP_ATTR, &[0x01, 2, 3], 100).is_err());
    }

    #[test]
    fn refuses_bad_streams() {
        let t = include_bytes!("../tests/data/zbm_text.zbm");
        // too small a limit, truncated, no magic
        assert!(decode(t, 100).is_err());
        assert!(decode(&t[..t.len() - 3], 70_000).is_err());
        assert!(decode(&t[1..], 70_000).is_err());
        assert!(decode(b"", 10).is_err());
        // an empty stream is the magic and the zero-length chunk
        assert_eq!(decode(b"ZBM\x09\x06\0\0\0\0\0", 10).unwrap(), b"");
        // a stored chunk
        let mut s = b"ZBM\x09".to_vec();
        s.extend_from_slice(&[11, 0, 0, 5, 0, 0]);
        s.extend_from_slice(b"hello");
        s.extend_from_slice(&[6, 0, 0, 0, 0, 0]);
        assert_eq!(decode(&s, 5).unwrap(), b"hello");
    }

    /// Mutated streams must never panic, loop or exceed the limit; when
    /// the C reference decoder is around, both must agree on every one.
    #[test]
    fn mutations_agree_with_the_reference_decoder() {
        let refdec = "/home/claude/ref/apfs/zbmref/ref";
        let have = std::path::Path::new(refdec).exists();
        let mut x = 0x1234_5678_9abc_def1u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let bases: [&[u8]; 3] = [
            include_bytes!("../tests/data/zbm_text.zbm"),
            include_bytes!("../tests/data/zbm_period3.zbm"),
            include_bytes!("../tests/data/zbm_period300.zbm"),
        ];
        let rounds = if have { 600 } else { 3000 };
        let (mut agree_ok, mut agree_err) = (0, 0);
        for i in 0..rounds {
            let mut s = bases[i % 3].to_vec();
            for _ in 0..=(next() % 4) {
                let at = (next() as usize) % s.len();
                match next() % 3 {
                    0 => s[at] ^= 1 << (next() % 8),
                    1 => s[at] = next() as u8,
                    _ => s.truncate(at.max(5)),
                }
            }
            let ours = decode(&s, 70_000);
            if !have {
                continue;
            }
            use std::io::Write;
            let mut child = std::process::Command::new(refdec)
                .arg("70000")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(&s).unwrap();
            let o = child.wait_with_output().unwrap();
            let theirs = o.stdout;
            match (ours, theirs.starts_with(b"OK ")) {
                (Ok(d), true) => {
                    let nl = theirs.iter().position(|&b| b == b'\n').unwrap();
                    assert_eq!(d, theirs[nl + 1..], "round {i}");
                    agree_ok += 1;
                }
                (Err(_), false) => agree_err += 1,
                (a, b) => panic!("round {i}: ours ok={} reference ok={b}", a.is_ok()),
            }
        }
        if have {
            eprintln!("zbm differential: {agree_ok} decoded alike, {agree_err} refused alike");
            assert!(agree_ok > 0 && agree_err > 0);
        }
    }
}
