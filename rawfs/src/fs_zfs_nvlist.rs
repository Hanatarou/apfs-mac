//! fs_zfs_nvlist — XDR-encoded name/value lists (vdev labels, the pool
//! configuration object, SA extended attributes).
//!
//! Decoding is bounded by the input: every length is checked against what
//! is left of the buffer, and nesting is limited, so a damaged list fails
//! cleanly instead of allocating or recursing without end.

use crate::fs_core::{FsError, Result};

const MAX_DEPTH: usize = 16;

/// Type codes of the nvpair data types used here.
pub const DT_BOOLEAN: u32 = 1;
pub const DT_UINT64: u32 = 8;
pub const DT_STRING: u32 = 9;
pub const DT_BYTE_ARRAY: u32 = 10;
pub const DT_UINT64_ARRAY: u32 = 16;
pub const DT_NVLIST: u32 = 19;
pub const DT_NVLIST_ARRAY: u32 = 20;

/// One decoded value.
#[derive(Debug, Clone, PartialEq)]
pub enum NvValue {
    Bool,
    U64(u64),
    /// Signed and 32-bit integers, widened.
    Int(i64),
    Str(String),
    Bytes(Vec<u8>),
    U64Array(Vec<u64>),
    List(NvList),
    ListArray(Vec<NvList>),
    /// A type this reader does not decode (skipped by its encoded size).
    Other(u32),
}

/// An ordered list of (name, value) pairs.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NvList {
    pub pairs: Vec<(String, NvValue)>,
}

impl NvList {
    pub fn get(&self, name: &str) -> Option<&NvValue> {
        self.pairs.iter().find(|(n, _)| n == name).map(|(_, v)| v)
    }

    pub fn u64(&self, name: &str) -> Option<u64> {
        match self.get(name)? {
            NvValue::U64(v) => Some(*v),
            NvValue::Int(v) => Some(*v as u64),
            _ => None,
        }
    }

    pub fn str(&self, name: &str) -> Option<&str> {
        match self.get(name)? {
            NvValue::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn list(&self, name: &str) -> Option<&NvList> {
        match self.get(name)? {
            NvValue::List(l) => Some(l),
            _ => None,
        }
    }

    pub fn lists(&self, name: &str) -> Option<&[NvList]> {
        match self.get(name)? {
            NvValue::ListArray(l) => Some(l),
            _ => None,
        }
    }

    /// Replaces or appends `name`.
    pub fn set(&mut self, name: &str, value: NvValue) {
        if let Some(p) = self.pairs.iter_mut().find(|(n, _)| n == name) {
            p.1 = value;
        } else {
            self.pairs.push((name.to_string(), value));
        }
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.pairs.len();
        self.pairs.retain(|(n, _)| n != name);
        before != self.pairs.len()
    }
}

fn bad(what: &str) -> FsError {
    FsError::Corrupt(format!("zfs nvlist: {what}"))
}

struct Xdr<'a> {
    b: &'a [u8],
    at: usize,
}

impl Xdr<'_> {
    fn u32(&mut self) -> Result<u32> {
        let s = self
            .b
            .get(self.at..self.at + 4)
            .ok_or_else(|| bad("truncated"))?;
        self.at += 4;
        Ok(u32::from_be_bytes(s.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64> {
        let s = self
            .b
            .get(self.at..self.at + 8)
            .ok_or_else(|| bad("truncated"))?;
        self.at += 8;
        Ok(u64::from_be_bytes(s.try_into().unwrap()))
    }

    /// `n` bytes, then the padding to four.
    fn padded(&mut self, n: usize) -> Result<&[u8]> {
        let end = self.at.checked_add(n).ok_or_else(|| bad("length"))?;
        let s = self
            .b
            .get(self.at..end)
            .ok_or_else(|| bad("truncated string"))?;
        self.at = (end + 3) & !3;
        Ok(s)
    }

    fn opaque(&mut self) -> Result<&[u8]> {
        let n = self.u32()? as usize;
        self.padded(n)
    }

    fn string(&mut self) -> Result<String> {
        let s = self.opaque()?;
        // Strings may or may not carry their terminating NUL.
        let s = s.split(|&c| c == 0).next().unwrap_or(&[]);
        Ok(String::from_utf8_lossy(s).into_owned())
    }

    fn count(&mut self, elem: usize) -> Result<usize> {
        let n = self.u32()? as usize;
        if n.saturating_mul(elem) > self.b.len().saturating_sub(self.at) {
            return Err(bad("array length"));
        }
        Ok(n)
    }

    fn list(&mut self, depth: usize) -> Result<NvList> {
        if depth > MAX_DEPTH {
            return Err(bad("nested too deep"));
        }
        let _version = self.u32()?;
        let _flags = self.u32()?;
        let mut out = NvList::default();
        loop {
            let start = self.at;
            let encoded = self.u32()? as usize;
            let _decoded = self.u32()?;
            if encoded == 0 {
                return Ok(out);
            }
            let end = start.checked_add(encoded).ok_or_else(|| bad("pair size"))?;
            if end > self.b.len() || encoded < 8 {
                return Err(bad("pair size"));
            }
            let name = self.string()?;
            let ty = self.u32()?;
            let nelem = self.u32()? as usize;
            let value = match ty {
                DT_BOOLEAN => NvValue::Bool,
                // byte, int16, uint16, int32, uint32, boolean_value, int8, uint8
                2..=6 | 21..=23 => NvValue::Int(self.u32()? as i32 as i64),
                7 | 18 => NvValue::Int(self.u64()? as i64),
                DT_UINT64 => NvValue::U64(self.u64()?),
                DT_STRING => NvValue::Str(self.string()?),
                DT_BYTE_ARRAY => {
                    // nelem bytes follow directly, padded to four.
                    NvValue::Bytes(self.padded(nelem)?.to_vec())
                }
                15 | DT_UINT64_ARRAY => {
                    let n = self.count(8)?;
                    let mut v = Vec::with_capacity(n);
                    for _ in 0..n {
                        v.push(self.u64()?);
                    }
                    NvValue::U64Array(v)
                }
                DT_NVLIST => NvValue::List(self.list(depth + 1)?),
                DT_NVLIST_ARRAY => {
                    if nelem > (end - self.at) / 8 {
                        return Err(bad("list array"));
                    }
                    let mut v = Vec::with_capacity(nelem);
                    for _ in 0..nelem {
                        v.push(self.list(depth + 1)?);
                    }
                    NvValue::ListArray(v)
                }
                other => NvValue::Other(other),
            };
            // The encoded size is authoritative for the next pair.
            if ty != DT_NVLIST && ty != DT_NVLIST_ARRAY {
                self.at = end;
            }
            out.pairs.push((name, value));
        }
    }
}

/// Decodes a packed list (with its 4-byte stream header).
pub fn decode(b: &[u8]) -> Result<NvList> {
    if b.len() < 4 {
        return Err(bad("too short"));
    }
    if b[0] != 1 {
        return Err(FsError::Unsupported(format!(
            "zfs nvlist encoding {} (only XDR is read)",
            b[0]
        )));
    }
    Xdr { b, at: 4 }.list(0)
}

/// Encodes a list as XDR with the stream header, as `nvlist_pack` does.
pub fn encode(l: &NvList) -> Vec<u8> {
    let mut out = vec![1, 1, 0, 0];
    encode_list(l, &mut out);
    out
}

fn put32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Zero padding up to a multiple of four.
fn pad4(out: &mut Vec<u8>) {
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn put_opaque(out: &mut Vec<u8>, b: &[u8]) {
    put32(out, b.len() as u32);
    out.extend_from_slice(b);
    pad4(out);
}

fn encode_list(l: &NvList, out: &mut Vec<u8>) {
    put32(out, 0); // version
    put32(out, 1); // NV_UNIQUE_NAME
    for (name, value) in &l.pairs {
        let start = out.len();
        put32(out, 0);
        put32(out, 0);
        put_opaque(out, name.as_bytes());
        let (ty, nelem) = match value {
            NvValue::Bool => (DT_BOOLEAN, 0),
            NvValue::U64(_) => (DT_UINT64, 1),
            NvValue::Int(_) => (7, 1),
            NvValue::Str(_) => (DT_STRING, 1),
            NvValue::Bytes(b) => (DT_BYTE_ARRAY, b.len()),
            NvValue::U64Array(v) => (DT_UINT64_ARRAY, v.len()),
            NvValue::List(_) => (DT_NVLIST, 1),
            NvValue::ListArray(v) => (DT_NVLIST_ARRAY, v.len()),
            NvValue::Other(t) => (*t, 0),
        };
        put32(out, ty);
        put32(out, nelem as u32);
        match value {
            NvValue::Bool | NvValue::Other(_) => {}
            NvValue::U64(v) => out.extend_from_slice(&v.to_be_bytes()),
            NvValue::Int(v) => out.extend_from_slice(&v.to_be_bytes()),
            NvValue::Str(s) => put_opaque(out, s.as_bytes()),
            NvValue::Bytes(b) => {
                out.extend_from_slice(b);
                pad4(out);
            }
            NvValue::U64Array(v) => {
                put32(out, v.len() as u32);
                for x in v {
                    out.extend_from_slice(&x.to_be_bytes());
                }
            }
            NvValue::List(l) => encode_list(l, out),
            NvValue::ListArray(v) => v.iter().for_each(|l| encode_list(l, out)),
        }
        let size = (out.len() - start) as u32;
        // The decoded (native) size is checked by libnvpair: the 16-byte
        // nvpair header and the name, then the value, each rounded up to 8.
        let align8 = |n: usize| n.div_ceil(8) * 8;
        let value = match value {
            NvValue::Bool | NvValue::Other(_) => 0,
            NvValue::U64(_) | NvValue::Int(_) => 8,
            NvValue::Str(s) => s.len() + 1,
            NvValue::Bytes(b) => b.len(),
            NvValue::U64Array(v) => 8 * v.len(),
            NvValue::List(_) => 24,
            NvValue::ListArray(v) => 32 * v.len(),
        };
        let decoded = align8(16 + name.len() + 1) + align8(value);
        out[start..start + 4].copy_from_slice(&size.to_be_bytes());
        out[start + 4..start + 8].copy_from_slice(&(decoded as u32).to_be_bytes());
    }
    put32(out, 0);
    put32(out, 0);
}
