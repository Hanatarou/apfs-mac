//! `integrity` segments of LVM2 (dm-integrity, `drivers/md/dm-integrity.c`):
//! a volume whose blocks carry a checksum (the tag), as LVM makes them under
//! raid images (`lvconvert --raidintegrity y`).
//!
//! The device (or the `meta_dev` volume for the metadata) holds, in sectors:
//!
//! - 8 of superblock: magic `integrt\0`, version, `log2_interleave_sectors`,
//!   tag size, journal sections, provided data sectors, flags,
//!   `log2_sectors_per_block`, `log2_blocks_per_bitmap_bit`, `recalc_sector`
//!   and the salt;
//! - the journal, `journal_sections` sections of `section_sectors` (a section
//!   is 8-sector blocks of entries and data sectors whose last 8 bytes are a
//!   commit id; in bitmap mode its first sectors hold the dirty bitmap);
//! - without `meta_dev`, areas of `2^log2_interleave_sectors` data sectors
//!   each preceded by the tags of that area, the run of tags padded to 4 KiB
//!   (128 KiB without the `FIXED_PADDING` flag); with `meta_dev`, the tags
//!   are one array after the journal and the data is the whole data volume.
//!
//! The tag of a block is the internal hash of `[salt] || le64(logical
//! sector) || data`, cut or zero padded to the tag size (crc32c as LE32 of
//! the usual value, crc32 as LE32 of the raw register started at 0).
//!
//! Reads check the tag of every block (not in recovery mode `R`, not in the
//! part a recalculation has not reached, not where the bitmap of a device
//! that was not closed cleanly says the tags may be stale) and fail with an
//! I/O error when it does not match, except for a block whose tag is the
//! marker of a discarded block. What a crash left in the journal is read as
//! part of the volume.
//!
//! Writes go through the journal the way the kernel does (and replays it):
//! the blocks and tags of one transaction are written to the first sections
//! with the commit ids of the next sequence, flushed, then written to their
//! places, flushed, and the journal is put back to the state of a clean
//! shutdown. A device that was not closed cleanly in bitmap mode gets its
//! tags of the dirty regions computed from the data (what the kernel's
//! recalculation does) before the first write.

use super::snap::{Layer, Lazy, Slice, corrupt_integ, corrupt_lv, lock, to_io, unsupported_version};
use super::text::Section;
use super::Vg;
use crate::crypto::hash::{HashAlg, digest as sha_digest};
use crate::disk::{le32, le64};
use crate::fs_core::{FsError, Result, eof_or};
use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};

const SB_SECTORS: u64 = 8;
const SB_MAGIC: &[u8; 8] = b"integrt\0";
const FLAG_HAVE_JOURNAL_MAC: u32 = 1;
const FLAG_RECALCULATING: u32 = 2;
const FLAG_DIRTY_BITMAP: u32 = 4;
const FLAG_FIXED_PADDING: u32 = 8;
const FLAG_FIXED_HMAC: u32 = 0x10;
const FLAG_INLINE: u32 = 0x20;
const FLAG_DISCARD_KEYED: u32 = 0x40;
/// Journal sectors hold 504 bytes of data and a commit id.
const JOURNAL_BLOCK_SECTORS: u64 = 8;
const N_COMMIT_IDS: usize = 4;
const COMMIT_BASE: [u64; N_COMMIT_IDS] =
    [0x1111_1111_1111_1111, 0x2222_2222_2222_2222, 0x3333_3333_3333_3333, 0x4444_4444_4444_4444];
/// The journal is read in pieces; a larger one is refused.
const MAX_JOURNAL_BYTES: u64 = 256 << 20;
/// Journal sections one transaction uses at most.
const MAX_TX_SECTIONS: u64 = 64;
const UNUSED: u32 = 0xffff_ffff;
const DISCARD_FILLER: u8 = 0xf6;
const BITMAP_BLOCK_BYTES: u64 = 4096;
const JOURNAL_POS: u64 = SB_SECTORS * 512;
/// Bytes of data read, checked or written at a time.
const STEP_BYTES: u64 = 1 << 20;

fn commit_id(seq: usize, section: u64, sector: u64) -> u64 {
    COMMIT_BASE[seq] ^ ((section << 32) ^ sector)
}

fn prev_seq(s: usize) -> usize {
    (s + N_COMMIT_IDS - 1) % N_COMMIT_IDS
}

fn next_seq(s: usize) -> usize {
    (s + 1) % N_COMMIT_IDS
}

// -------------------------------------------------------------- geometry

/// The layout of a dm-integrity device (sizes in 512-byte sectors unless
/// said otherwise).
#[derive(Debug, Clone)]
struct Geo {
    /// The metadata is on its own volume.
    meta_dev: bool,
    l2spb: u32,
    l2i: u32,
    tag_size: usize,
    journal_sections: u64,
    entry_size: usize,
    section_entries: u64,
    section_sectors: u64,
    initial_sectors: u64,
    run: u64,
    provided: u64,
}

impl Geo {
    fn spb(&self) -> u64 {
        1 << self.l2spb
    }

    fn block_bytes(&self) -> usize {
        (512u64 << self.l2spb) as usize
    }

    fn section_bytes(&self) -> usize {
        (self.section_sectors * 512) as usize
    }

    fn journal_bytes(&self) -> u64 {
        self.section_sectors * self.journal_sections * 512
    }

    /// (area, offset in the area) of a data sector.
    fn area_offset(&self, sector: u64) -> (u64, u64) {
        if self.meta_dev {
            (0, sector)
        } else {
            (sector >> self.l2i, sector & ((1u64 << self.l2i) - 1))
        }
    }

    /// Byte position on the data volume of data sector `offset` of `area`.
    fn data_pos(&self, area: u64, offset: u64) -> Option<u64> {
        if self.meta_dev {
            return offset.checked_mul(512);
        }
        let a = area.checked_shl(self.l2i)?;
        let r = area.checked_add(1)?.checked_mul(self.run)?;
        a.checked_add(r)?.checked_add(self.initial_sectors)?.checked_add(offset)?.checked_mul(512)
    }

    /// Byte position on the metadata volume of the tag of a block.
    fn tag_pos(&self, area: u64, offset: u64) -> Option<u64> {
        let s = if self.meta_dev {
            self.initial_sectors
        } else {
            self.initial_sectors
                .checked_add(area.checked_shl(self.l2i)?)?
                .checked_add(area.checked_mul(self.run)?)?
        };
        s.checked_mul(512)?.checked_add((offset >> self.l2spb).checked_mul(self.tag_size as u64)?)
    }

    /// Byte offset of journal entry `n` inside its section.
    fn entry_off(&self, n: u64) -> usize {
        ((n % JOURNAL_BLOCK_SECTORS) * 512) as usize + (n / JOURNAL_BLOCK_SECTORS) as usize * self.entry_size
    }
}

/// The geometry the superblock describes, checked against the volumes.
fn geometry(sb: &[u8], meta_dev: bool, data_len: u64, meta_len: u64) -> Result<Geo> {
    let (version, l2i, tag_size, sections) = (sb[8], sb[9], u16::from_le_bytes([sb[10], sb[11]]), le32(sb, 12));
    let (provided, flags, l2spb) = (le64(sb, 16), le32(sb, 24), sb[28]);
    if !(1..=7).contains(&version) {
        return Err(unsupported_version("dm-integrity superblock", version));
    }
    if flags & FLAG_INLINE != 0 {
        return Err(FsError::Unsupported(
            "LVM2: dm-integrity inline mode is not supported (the tags live in the integrity metadata of the disk itself, which an image does not hold)".into(),
        ));
    }
    if flags & FLAG_HAVE_JOURNAL_MAC != 0 {
        return Err(FsError::Unsupported(
            "LVM2: the dm-integrity journal has a MAC, which is not supported (its key is not stored anywhere on the disk)".into(),
        ));
    }
    let l2i_ok = if meta_dev { l2i == 0 } else { (3..=31).contains(&l2i) };
    if !l2i_ok || l2spb > 3 || (!meta_dev && l2spb > l2i) {
        return Err(corrupt_integ("the dm-integrity superblock has an impossible block or interleave size"));
    }
    if tag_size == 0 || tag_size > 255 || sections == 0 {
        return Err(corrupt_integ("the dm-integrity superblock has an impossible tag size or journal"));
    }
    let tag_size = usize::from(tag_size);
    let spb = 1u64 << l2spb;
    let entry_size = (8 + 8 * spb as usize + tag_size).div_ceil(8) * 8;
    let eps = 504 / entry_size;
    if eps == 0 {
        return Err(corrupt_integ("the dm-integrity superblock has an impossible tag size or journal"));
    }
    let section_entries = eps as u64 * JOURNAL_BLOCK_SECTORS;
    let section_sectors = (section_entries << l2spb) + JOURNAL_BLOCK_SECTORS;
    let journal_sectors = section_sectors
        .checked_mul(u64::from(sections))
        .ok_or_else(|| corrupt_integ("the dm-integrity journal is too large"))?;
    if journal_sectors * 512 > MAX_JOURNAL_BYTES {
        return Err(FsError::Unsupported("LVM2: dm-integrity journal larger than 256 MiB is not supported".into()));
    }
    let initial_sectors = SB_SECTORS + journal_sectors;
    if provided == 0 || provided > 1 << 50 {
        return Err(corrupt_integ("the dm-integrity superblock has an impossible size"));
    }
    let pad: u64 = if flags & FLAG_FIXED_PADDING != 0 { 4096 } else { 131072 };
    let run = if meta_dev { 0 } else { ((tag_size as u64) << (l2i - l2spb)).div_ceil(pad) * pad / 512 };
    let g = Geo {
        meta_dev,
        l2spb: u32::from(l2spb),
        l2i: u32::from(l2i),
        tag_size,
        journal_sections: u64::from(sections),
        entry_size,
        section_entries,
        section_sectors,
        initial_sectors,
        run,
        provided,
    };
    let toosmall = || corrupt_integ("the dm-integrity volume is smaller than its superblock says");
    if meta_dev {
        let tags = (provided >> l2spb).checked_mul(tag_size as u64).ok_or_else(toosmall)?;
        if initial_sectors * 512 + tags > meta_len || provided * 512 > data_len {
            return Err(toosmall());
        }
    } else {
        if initial_sectors + 8 >= data_len / 512 {
            return Err(corrupt_integ("the dm-integrity journal does not fit the volume"));
        }
        let (area, off) = g.area_offset(provided - 1);
        let last = g
            .data_pos(area, off)
            .and_then(|s| s.checked_add(spb * 512))
            .ok_or_else(|| corrupt_integ("the dm-integrity superblock has an impossible size"))?;
        if last > data_len {
            return Err(toosmall());
        }
    }
    Ok(g)
}

/// `log2_blocks_per_bitmap_bit` as the kernel computes it for this table.
fn expected_l2b(g: &Geo, sectors_per_bit: Option<u64>) -> u32 {
    let mut l2s = match sectors_per_bit {
        Some(s) if s.is_power_of_two() => s.trailing_zeros(),
        _ => 15,
    };
    l2s = l2s.max(g.l2spb);
    let bits_in_journal = (g.section_sectors * g.journal_sections).saturating_mul(1 << 12).min(u64::from(u32::MAX));
    while l2s < 62 && bits_in_journal < (g.provided + (1u64 << l2s) - 1) >> l2s {
        l2s += 1;
    }
    l2s - g.l2spb
}

// ------------------------------------------------------------------ tags

#[derive(Clone, Copy, Debug)]
enum Hash {
    Crc32c,
    Crc32,
    Crct10dif,
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha3(usize),
    Rmd160,
    Xxh64,
    Blake2b(usize),
    Blake2s(usize),
}

fn parse_hash(name: &str) -> Option<Hash> {
    Some(match name {
        "crc32c" => Hash::Crc32c,
        "crc32" => Hash::Crc32,
        "crct10dif" => Hash::Crct10dif,
        "md5" => Hash::Md5,
        "sha1" => Hash::Sha1,
        "sha224" => Hash::Sha224,
        "sha256" => Hash::Sha256,
        "sha384" => Hash::Sha384,
        "sha512" => Hash::Sha512,
        "sha3-224" => Hash::Sha3(28),
        "sha3-256" => Hash::Sha3(32),
        "sha3-384" => Hash::Sha3(48),
        "sha3-512" => Hash::Sha3(64),
        "rmd160" | "ripemd160" => Hash::Rmd160,
        "xxhash64" => Hash::Xxh64,
        "blake2b-160" => Hash::Blake2b(20),
        "blake2b-256" => Hash::Blake2b(32),
        "blake2b-384" => Hash::Blake2b(48),
        "blake2b-512" => Hash::Blake2b(64),
        "blake2s-128" => Hash::Blake2s(16),
        "blake2s-160" => Hash::Blake2s(20),
        "blake2s-224" => Hash::Blake2s(28),
        "blake2s-256" => Hash::Blake2s(32),
        _ => return None,
    })
}

fn crc_table(poly: u32) -> [u32; 256] {
    let mut t = [0u32; 256];
    for (i, e) in t.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ poly } else { c >> 1 };
        }
        *e = c;
    }
    t
}

/// Reflected CRC-32 register update.
fn crc_raw(t: &[u32; 256], init: u32, data: &[u8]) -> u32 {
    data.iter().fold(init, |c, &b| (c >> 8) ^ t[((c ^ u32::from(b)) & 0xFF) as usize])
}

fn crc32_table() -> &'static [u32; 256] {
    static T: OnceLock<[u32; 256]> = OnceLock::new();
    T.get_or_init(|| crc_table(0xEDB8_8320))
}

fn crc32c_table() -> &'static [u32; 256] {
    static T: OnceLock<[u32; 256]> = OnceLock::new();
    T.get_or_init(|| crc_table(0x82F6_3B78))
}

fn crct10dif(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 { (crc << 1) ^ 0x8BB7 } else { crc << 1 };
        }
    }
    crc
}

fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14,
        20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6,
        10, 15, 21,
    ];
    let k: Vec<u32> = (0..64).map(|i| ((f64::from(i + 1)).sin().abs() * 4_294_967_296.0) as u32).collect();
    let (mut a0, mut b0, mut c0, mut d0) = (0x6745_2301u32, 0xefcd_ab89u32, 0x98ba_dcfeu32, 0x1032_5476u32);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_le_bytes());
    for chunk in msg.chunks(64) {
        let m: Vec<u32> = chunk.chunks(4).map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]])).collect();
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64usize {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f2 = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, v) in [a0, b0, c0, d0].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

fn keccak_f(a: &mut [u64; 25]) {
    let mut lfsr: u8 = 1;
    for _ in 0..24 {
        let mut rc = 0u64;
        for j in 0..7 {
            let bit = lfsr & 1 != 0;
            lfsr = if lfsr & 0x80 != 0 { (lfsr << 1) ^ 0x71 } else { lfsr << 1 };
            if bit {
                rc |= 1u64 << ((1u32 << j) - 1);
            }
        }
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut cur = a[1];
        let (mut x, mut y) = (1usize, 0usize);
        for t in 0..24usize {
            let (nx, ny) = (y, (2 * x + 3 * y) % 5);
            let tmp = a[nx + 5 * ny];
            a[nx + 5 * ny] = cur.rotate_left((((t + 1) * (t + 2) / 2) % 64) as u32);
            cur = tmp;
            x = nx;
            y = ny;
        }
        for y in 0..5 {
            let row = [a[5 * y], a[5 * y + 1], a[5 * y + 2], a[5 * y + 3], a[5 * y + 4]];
            for x in 0..5 {
                a[x + 5 * y] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        a[0] ^= rc;
    }
}

fn sha3(data: &[u8], out_len: usize) -> Vec<u8> {
    let rate = 200 - 2 * out_len;
    let mut msg = data.to_vec();
    msg.push(0x06);
    while !msg.len().is_multiple_of(rate) {
        msg.push(0);
    }
    let last = msg.len() - 1;
    msg[last] |= 0x80;
    let mut st = [0u64; 25];
    for block in msg.chunks(rate) {
        for (i, w) in block.chunks(8).enumerate() {
            let mut b = [0u8; 8];
            b.copy_from_slice(w);
            st[i] ^= u64::from_le_bytes(b);
        }
        keccak_f(&mut st);
    }
    let mut out = Vec::with_capacity(out_len);
    for w in st.iter() {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out.truncate(out_len);
    out
}

impl Hash {
    fn digest(self, data: &[u8]) -> Vec<u8> {
        use blake2::digest::consts::{U16, U20, U28, U32, U48, U64};
        use sha2::Digest;
        match self {
            Hash::Crc32c => (!crc_raw(crc32c_table(), 0xFFFF_FFFF, data)).to_le_bytes().to_vec(),
            Hash::Crc32 => crc_raw(crc32_table(), 0, data).to_le_bytes().to_vec(),
            Hash::Crct10dif => crct10dif(data).to_le_bytes().to_vec(),
            Hash::Md5 => md5(data).to_vec(),
            Hash::Sha1 => sha_digest(HashAlg::Sha1, data),
            Hash::Sha224 => sha2::Sha224::digest(data).to_vec(),
            Hash::Sha256 => sha_digest(HashAlg::Sha256, data),
            Hash::Sha384 => sha2::Sha384::digest(data).to_vec(),
            Hash::Sha512 => sha_digest(HashAlg::Sha512, data),
            Hash::Sha3(n) => sha3(data, n),
            Hash::Rmd160 => sha_digest(HashAlg::Ripemd160, data),
            Hash::Xxh64 => xxhash_rust::xxh64::xxh64(data, 0).to_le_bytes().to_vec(),
            Hash::Blake2b(20) => blake2::Blake2b::<U20>::digest(data).to_vec(),
            Hash::Blake2b(32) => blake2::Blake2b::<U32>::digest(data).to_vec(),
            Hash::Blake2b(48) => blake2::Blake2b::<U48>::digest(data).to_vec(),
            Hash::Blake2b(_) => blake2::Blake2b::<U64>::digest(data).to_vec(),
            Hash::Blake2s(16) => blake2::Blake2s::<U16>::digest(data).to_vec(),
            Hash::Blake2s(20) => blake2::Blake2s::<U20>::digest(data).to_vec(),
            Hash::Blake2s(28) => blake2::Blake2s::<U28>::digest(data).to_vec(),
            Hash::Blake2s(_) => blake2::Blake2s::<U32>::digest(data).to_vec(),
        }
    }
}

/// The algorithms written here (not taken from a library) agree with their
/// published check values; a volume that needs one that does not is not
/// opened, so a tag it computes is never wrong.
fn selftest() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        let std_crc = |t: &[u32; 256]| !crc_raw(t, 0xFFFF_FFFF, b"123456789");
        std_crc(crc32_table()) == 0xCBF4_3926
            && std_crc(crc32c_table()) == 0xE306_9283
            && crct10dif(b"123456789") == 0xD0DB
            && md5(b"abc")[..4] == [0x90, 0x01, 0x50, 0x98]
            && md5(b"abc")[12..] == [0x28, 0xe1, 0x7f, 0x72]
            && sha3(b"abc", 32)[..4] == [0x3a, 0x98, 0x5d, 0xa7]
            && sha3(b"abc", 32)[28..] == [0x11, 0x43, 0x15, 0x32]
    })
}

struct Tagger {
    hash: Hash,
    tag_size: usize,
    salt: Option<[u8; 16]>,
    discard_keyed: bool,
}

impl Tagger {
    /// The tag of the block of logical sector `sector` holding `data`.
    fn tag(&self, sector: u64, data: &[u8]) -> Vec<u8> {
        let mut input = Vec::with_capacity(24 + data.len());
        if let Some(s) = &self.salt {
            input.extend_from_slice(s);
        }
        input.extend_from_slice(&sector.to_le_bytes());
        input.extend_from_slice(data);
        let mut t = self.hash.digest(&input);
        t.resize(self.tag_size, 0);
        t
    }

    fn matches(&self, sector: u64, data: &[u8], stored: &[u8]) -> bool {
        if stored == self.tag(sector, data).as_slice() {
            return true;
        }
        // A block that was discarded carries a marker instead of a tag.
        stored.iter().all(|b| *b == DISCARD_FILLER) || (self.discard_keyed && stored == self.tag(sector, &[]).as_slice())
    }
}

// --------------------------------------------------------------- journal

/// What a journal a crash left holds: blocks (data and tag) by sector.
struct Scan {
    overlay: BTreeMap<u64, (Vec<u8>, Vec<u8>)>,
    /// Every sector carries the first commit id and no entry is in use: the
    /// state of a freshly formatted journal.
    pristine: bool,
}

impl Geo {
    fn entry_unused(&self, sec: &[u8], n: u64) -> bool {
        le32(sec, self.entry_off(n) + 4) == UNUSED
    }

    fn set_entry_unused(&self, sec: &mut [u8], n: u64) {
        let o = self.entry_off(n) + 4;
        sec[o..o + 4].copy_from_slice(&UNUSED.to_le_bytes());
    }

    /// The blocks the entries of one section describe, applied on `out` in
    /// entry order (`do_journal_write` with `from_replay`).
    fn collect(&self, sec: &[u8], out: &mut BTreeMap<u64, (Vec<u8>, Vec<u8>)>) {
        let spb = self.spb();
        for n in 0..self.section_entries {
            let o = self.entry_off(n);
            let hi = le32(sec, o + 4);
            if hi == UNUSED || hi == UNUSED - 1 {
                continue;
            }
            let mut s = le64(sec, o);
            if s >= self.provided {
                continue;
            }
            s &= !(spb - 1);
            let mut data = Vec::with_capacity(self.block_bytes());
            for k in 0..spb {
                let at = ((JOURNAL_BLOCK_SECTORS + (n << self.l2spb) + k) * 512) as usize;
                data.extend_from_slice(&sec[at..at + 504]);
                let lb = o + 8 + 8 * k as usize;
                data.extend_from_slice(&sec[lb..lb + 8]);
            }
            let tag_at = o + 8 + 8 * spb as usize;
            out.insert(s, (data, sec[tag_at..tag_at + self.tag_size].to_vec()));
        }
    }

    fn read_section(&self, meta: &Slice, i: u64, buf: &mut [u8]) -> io::Result<()> {
        meta.read(JOURNAL_POS + i * self.section_bytes() as u64, buf)
    }
}

/// Port of the reading half of `replay_journal`.
fn scan_journal(meta: &Slice, g: &Geo) -> io::Result<Scan> {
    let n = g.journal_sections;
    let mut sec = vec![0u8; g.section_bytes()];
    let mut used = [false; N_COMMIT_IDS];
    let mut max_section = [0u64; N_COMMIT_IDS];
    let mut all_unused = true;
    let mut only_first = true;
    for i in 0..n {
        g.read_section(meta, i, &mut sec)?;
        for j in 0..g.section_sectors {
            let id = le64(&sec, (j * 512 + 504) as usize);
            match (0..N_COMMIT_IDS).find(|&k| commit_id(k, i, j) == id) {
                Some(k) => {
                    used[k] = true;
                    max_section[k] = i;
                    if k != 0 {
                        only_first = false;
                    }
                }
                // an unknown commit id: the kernel clears the journal
                None => return Ok(Scan { overlay: BTreeMap::new(), pristine: false }),
            }
        }
        if all_unused {
            all_unused = (0..g.section_entries).all(|e| g.entry_unused(&sec, e));
        }
    }
    if all_unused {
        return Ok(Scan { overlay: BTreeMap::new(), pristine: only_first });
    }
    let unused = if !used[N_COMMIT_IDS - 1] {
        let mut u = N_COMMIT_IDS - 1;
        while u != 0 && !used[u - 1] {
            u -= 1;
        }
        u
    } else {
        match used.iter().position(|x| !x) {
            Some(u) => u,
            None => return Ok(Scan { overlay: BTreeMap::new(), pristine: false }),
        }
    };
    let last_used = prev_seq(unused);
    let mut want = prev_seq(last_used);
    let mut journal_empty = false;
    if !used[want] && used[prev_seq(want)] {
        journal_empty = true;
    }
    let mut i = max_section[last_used] + 1;
    if i >= n {
        want = next_seq(want);
        i = 0;
    }
    let mut overlay = BTreeMap::new();
    'sections: for _ in 0..n {
        g.read_section(meta, i, &mut sec)?;
        for j in 0..g.section_sectors {
            if le64(&sec, (j * 512 + 504) as usize) != commit_id(want, i, j) {
                break 'sections;
            }
        }
        if !journal_empty {
            g.collect(&sec, &mut overlay);
        }
        i += 1;
        if i >= n {
            want = next_seq(want);
            i = 0;
        }
    }
    Ok(Scan { overlay, pristine: false })
}

// ----------------------------------------------------------------- state

/// The dirty bitmap of a device that was not closed cleanly (bitmap mode),
/// until the tags of its regions are computed again.
struct Dirty {
    /// Every block counts as dirty (not bitmap mode, or a bitmap this table
    /// does not describe).
    all: bool,
    bits: Vec<u8>,
    l2b: u32,
}

struct State {
    overlay: BTreeMap<u64, (Vec<u8>, Vec<u8>)>,
    /// The journal must be applied and reset before the first write.
    normalize: bool,
    dirty: Option<Dirty>,
}

struct Integ {
    name: String,
    data: Slice,
    meta: Slice,
    geo: Geo,
    tagger: Tagger,
    sb: Vec<u8>,
    mode: u8,
    /// Bytes of the volume.
    size: u64,
    recalc: Option<u64>,
    l2b: u32,
    state: Lazy<State>,
}

impl Integ {
    fn flags(&self) -> u32 {
        le32(&self.sb, 24)
    }

    fn load(&self) -> Result<State> {
        if self.mode == b'R' {
            return Ok(State { overlay: BTreeMap::new(), normalize: false, dirty: None });
        }
        if self.flags() & FLAG_DIRTY_BITMAP != 0 {
            let g = &self.geo;
            let sb_l2b = u32::from(self.sb[29]);
            let mut d = Dirty { all: true, bits: Vec::new(), l2b: self.l2b };
            if self.mode == b'B' && sb_l2b == self.l2b {
                let n_bits = ((g.provided >> g.l2spb) + (1u64 << self.l2b) - 1) >> self.l2b;
                let bytes = n_bits.div_ceil(BITMAP_BLOCK_BYTES * 8) * BITMAP_BLOCK_BYTES;
                if bytes > g.journal_bytes() {
                    return Err(corrupt_integ("the dm-integrity bitmap does not fit the journal"));
                }
                let mut bits = vec![0u8; bytes as usize];
                self.meta.read(JOURNAL_POS, &mut bits)?;
                d = Dirty { all: false, bits, l2b: self.l2b };
            }
            return Ok(State { overlay: BTreeMap::new(), normalize: false, dirty: Some(d) });
        }
        let s = scan_journal(&self.meta, &self.geo)?;
        Ok(State { overlay: s.overlay, normalize: !s.pristine, dirty: None })
    }

    fn state(&self) -> Result<Arc<Mutex<State>>> {
        self.state.get(|| self.load())
    }

    /// (blocks in the run, byte position of the data, byte position of the
    /// tags) of the run of blocks that starts at block `b` and stays in one
    /// area, up to `end`.
    fn layout(&self, b: u64, end: u64) -> io::Result<(u64, u64, u64)> {
        let g = &self.geo;
        let (area, off) = g.area_offset(b * g.spb());
        let run = if g.meta_dev { end - b } else { (((1u64 << g.l2i) - off) >> g.l2spb).min(end - b) };
        let oor = || io::Error::other("LVM2: integrity sector out of range");
        Ok((run, g.data_pos(area, off).ok_or_else(oor)?, g.tag_pos(area, off).ok_or_else(oor)?))
    }

    /// The raw blocks `first..first+n` and their tags, as the volumes hold
    /// them after the journal.
    fn raw(&self, st: &State, first: u64, n: u64) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let g = &self.geo;
        let (bs, ts) = (g.block_bytes(), g.tag_size);
        let mut data = vec![0u8; n as usize * bs];
        let mut tags = vec![0u8; n as usize * ts];
        let end = first + n;
        let mut b = first;
        while b < end {
            let (run, dp, tp) = self.layout(b, end)?;
            let i0 = (b - first) as usize;
            let run = run as usize;
            self.data.read(dp, &mut data[i0 * bs..(i0 + run) * bs])?;
            self.meta.read(tp, &mut tags[i0 * ts..(i0 + run) * ts])?;
            b += run as u64;
        }
        for i in 0..n as usize {
            if let Some((d, t)) = st.overlay.get(&((first + i as u64) * g.spb())) {
                data[i * bs..(i + 1) * bs].copy_from_slice(d);
                tags[i * ts..(i + 1) * ts].copy_from_slice(t);
            }
        }
        Ok((data, tags))
    }

    /// Whether the tag of block `blk` is not to be checked.
    fn skips(&self, st: &State, blk: u64) -> bool {
        let g = &self.geo;
        if self.mode == b'R' {
            return true;
        }
        if self.recalc.is_some_and(|r| blk * g.spb() >= r) {
            return true;
        }
        match &st.dirty {
            Some(d) if d.all => true,
            Some(d) => {
                let bit = blk >> d.l2b;
                d.bits.get((bit / 8) as usize).is_some_and(|v| (v >> (bit % 8)) & 1 == 1)
            }
            None => false,
        }
    }

    /// The blocks `first..first+n` checked against their tags.
    fn plain(&self, st: &State, first: u64, n: u64) -> io::Result<Vec<u8>> {
        let g = &self.geo;
        let (data, tags) = self.raw(st, first, n)?;
        let (bs, ts) = (g.block_bytes(), g.tag_size);
        for i in 0..n as usize {
            let blk = first + i as u64;
            if self.skips(st, blk) {
                continue;
            }
            let sector = blk * g.spb();
            if !self.tagger.matches(sector, &data[i * bs..(i + 1) * bs], &tags[i * ts..(i + 1) * ts]) {
                return Err(io::Error::other(format!(
                    "LVM2: integrity checksum failure of volume '{}' at sector {sector}",
                    self.name
                )));
            }
        }
        Ok(data)
    }

    /// Writes data and tags of blocks (sector, data, tag) to their places,
    /// runs of neighbours in one write.
    fn apply(&self, blocks: &[(u64, &[u8], &[u8])]) -> io::Result<()> {
        let g = &self.geo;
        let mut data: Option<(u64, Vec<u8>)> = None;
        let mut tags: Option<(u64, Vec<u8>)> = None;
        let put = |run: &mut Option<(u64, Vec<u8>)>, to: &Slice| -> io::Result<()> {
            if let Some((at, v)) = run.take() {
                to.write(at, &v)?;
            }
            Ok(())
        };
        for (sec, d, t) in blocks {
            let (area, off) = g.area_offset(*sec);
            let oor = || io::Error::other("LVM2: integrity sector out of range");
            let da = g.data_pos(area, off).ok_or_else(oor)?;
            let ta = g.tag_pos(area, off).ok_or_else(oor)?;
            match &mut data {
                Some((at, v)) if *at + v.len() as u64 == da => v.extend_from_slice(d),
                _ => {
                    put(&mut data, &self.data)?;
                    data = Some((da, d.to_vec()));
                }
            }
            match &mut tags {
                Some((at, v)) if *at + v.len() as u64 == ta => v.extend_from_slice(t),
                _ => {
                    put(&mut tags, &self.meta)?;
                    tags = Some((ta, t.to_vec()));
                }
            }
        }
        put(&mut data, &self.data)?;
        put(&mut tags, &self.meta)
    }

    /// One journal section for `blocks` (up to `section_entries`), with the
    /// labels of commit sequence `seq`.
    fn build_section(&self, blocks: &[(u64, Vec<u8>, Vec<u8>)], section: u64, seq: usize, out: &mut [u8]) {
        let g = &self.geo;
        out.fill(0);
        for n in 0..g.section_entries {
            g.set_entry_unused(out, n);
        }
        for (n, (sec, d, t)) in blocks.iter().enumerate() {
            let n = n as u64;
            let o = g.entry_off(n);
            out[o..o + 8].copy_from_slice(&sec.to_le_bytes());
            for k in 0..g.spb() as usize {
                let src = &d[k * 512..(k + 1) * 512];
                let at = ((JOURNAL_BLOCK_SECTORS + (n << g.l2spb)) as usize + k) * 512;
                out[at..at + 504].copy_from_slice(&src[..504]);
                // the last 8 bytes of the sector go into the entry; the
                // sector itself carries the commit id there
                out[o + 8 + 8 * k..o + 16 + 8 * k].copy_from_slice(&src[504..]);
            }
            let tag_at = o + 8 + 8 * g.spb() as usize;
            out[tag_at..tag_at + g.tag_size].copy_from_slice(t);
        }
        for j in 0..g.section_sectors {
            let at = (j * 512 + 504) as usize;
            out[at..at + 8].copy_from_slice(&commit_id(seq, section, j).to_le_bytes());
        }
    }

    /// Writes journal sections `0..count` in the state of a fresh journal.
    fn reset_journal(&self, count: u64) -> io::Result<()> {
        let g = &self.geo;
        let per = ((16 << 20) / g.section_bytes().max(1)).max(1) as u64;
        let mut buf = vec![0u8; g.section_bytes()];
        let mut i = 0;
        while i < count {
            let take = per.min(count - i);
            let mut big = Vec::with_capacity(take as usize * buf.len());
            for s in i..i + take {
                self.build_section(&[], s, 0, &mut buf);
                big.extend_from_slice(&buf);
            }
            self.meta.write(JOURNAL_POS + i * buf.len() as u64, &big)?;
            i += take;
        }
        Ok(())
    }

    /// Applies what a crash left in the journal and resets it.
    fn normalize(&self, st: &mut State) -> io::Result<()> {
        let items: Vec<(u64, Vec<u8>, Vec<u8>)> =
            st.overlay.iter().map(|(s, (d, t))| (*s, d.clone(), t.clone())).collect();
        let refs: Vec<(u64, &[u8], &[u8])> = items.iter().map(|(s, d, t)| (*s, &d[..], &t[..])).collect();
        self.apply(&refs)?;
        self.flush_all()?;
        self.reset_journal(self.geo.journal_sections)?;
        self.flush_all()?;
        st.overlay.clear();
        st.normalize = false;
        Ok(())
    }

    fn flush_all(&self) -> io::Result<()> {
        self.data.flush()?;
        self.meta.flush()
    }

    /// Journal commit, then data and tags, then the journal is cleared.
    fn commit(&self, st: &mut State, blocks: &[(u64, Vec<u8>, Vec<u8>)]) -> io::Result<()> {
        if st.normalize {
            self.normalize(st)?;
        }
        let g = &self.geo;
        let per_tx = (g.section_entries * g.journal_sections.min(MAX_TX_SECTIONS)) as usize;
        for batch in blocks.chunks(per_tx) {
            let t = (batch.len() as u64).div_ceil(g.section_entries);
            let sb = g.section_bytes();
            let mut j = vec![0u8; t as usize * sb];
            for (s, part) in batch.chunks(g.section_entries as usize).enumerate() {
                self.build_section(part, s as u64, 1, &mut j[s * sb..(s + 1) * sb]);
            }
            // 1. the journal, complete before anything else moves
            self.meta.write(JOURNAL_POS, &j)?;
            self.flush_all()?;
            // 2. the blocks and their tags
            let refs: Vec<(u64, &[u8], &[u8])> = batch.iter().map(|(s, d, t)| (*s, &d[..], &t[..])).collect();
            self.apply(&refs)?;
            self.flush_all()?;
            // 3. nothing left to replay
            self.reset_journal(t)?;
            self.flush_all()?;
        }
        Ok(())
    }

    /// Computes the tags of the dirty regions again from the data, clears the
    /// dirty flag and the bitmap (what the kernel does when it resumes a
    /// device that was not closed cleanly).
    fn recover(&self, st: &mut State) -> io::Result<()> {
        let Some(d) = st.dirty.take() else { return Ok(()) };
        let r = self.recompute(&d);
        if r.is_err() {
            st.dirty = Some(d);
        } else {
            st.overlay.clear();
            st.normalize = false;
        }
        r
    }

    fn recompute(&self, d: &Dirty) -> io::Result<()> {
        let g = &self.geo;
        let total = g.provided >> g.l2spb;
        let mut regions: Vec<(u64, u64)> = Vec::new();
        if d.all {
            regions.push((0, total));
        } else {
            let n_bits = (total + (1u64 << d.l2b) - 1) >> d.l2b;
            for bit in 0..n_bits {
                if (d.bits[(bit / 8) as usize] >> (bit % 8)) & 1 == 1 {
                    let (a, b) = (bit << d.l2b, ((bit + 1) << d.l2b).min(total));
                    match regions.last_mut() {
                        Some(last) if last.1 == a => last.1 = b,
                        _ => regions.push((a, b)),
                    }
                }
            }
        }
        let step = (STEP_BYTES / g.block_bytes() as u64).max(1);
        let (bs, ts) = (g.block_bytes(), g.tag_size);
        for (from, to) in regions {
            let mut b = from;
            while b < to {
                let (run, dp, tp) = self.layout(b, to.min(b + step))?;
                let mut data = vec![0u8; run as usize * bs];
                self.data.read(dp, &mut data)?;
                let mut tags = Vec::with_capacity(run as usize * ts);
                for i in 0..run as usize {
                    tags.extend_from_slice(&self.tagger.tag((b + i as u64) * g.spb(), &data[i * bs..(i + 1) * bs]));
                }
                self.meta.write(tp, &tags)?;
                b += run;
            }
        }
        self.flush_all()?;
        // The flag first: a crash after it leaves a bitmap that says nothing
        // is dirty, or garbage the journal scan clears.
        let mut sb = self.sb.clone();
        let flags = le32(&sb, 24) & !FLAG_DIRTY_BITMAP;
        sb[24..28].copy_from_slice(&flags.to_le_bytes());
        self.meta.put(0, &sb[..512])?;
        self.flush_all()?;
        self.reset_journal(g.journal_sections)?;
        self.flush_all()
    }
}

impl Layer for Integ {
    fn read(&self, rel: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if rel.checked_add(buf.len() as u64).is_none_or(|e| e > self.size) {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "LVM2: read past the end of the integrity volume"));
        }
        let bs = self.geo.block_bytes() as u64;
        let (first, last) = (rel / bs, (rel + buf.len() as u64 - 1) / bs);
        let state = self.state().map_err(to_io)?;
        let st = lock(&state);
        let step = (STEP_BYTES / bs).max(1);
        let (mut b, mut done) = (first, 0usize);
        while b <= last {
            let n = step.min(last - b + 1);
            let p = self.plain(&st, b, n)?;
            let from = if b == first { (rel - first * bs) as usize } else { 0 };
            let take = (p.len() - from).min(buf.len() - done);
            buf[done..done + take].copy_from_slice(&p[from..from + take]);
            done += take;
            b += n;
        }
        Ok(())
    }

    fn check_write(&self, rel: u64, len: usize) -> Result<()> {
        if self.mode == b'R' {
            return Err(FsError::WriteRefused(format!(
                "LVM2: integrity volume '{}' is in recovery mode, which keeps no tags, so it is not written",
                self.name
            )));
        }
        if rel.checked_add(len as u64).is_none_or(|e| e > self.size) {
            return Err(FsError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "write past the end of the integrity volume",
            )));
        }
        self.state().map(|_| ())
    }

    fn write(&self, rel: u64, buf: &[u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let g = &self.geo;
        let bs = g.block_bytes() as u64;
        let (first, last) = (rel / bs, (rel + buf.len() as u64 - 1) / bs);
        let state = self.state()?;
        let mut st = lock(&state);
        if st.dirty.is_some() {
            self.recover(&mut st)?;
        }
        let step = (STEP_BYTES / bs).max(1);
        let (mut b, mut done) = (first, 0usize);
        while b <= last {
            let n = step.min(last - b + 1);
            let mut pt = vec![0u8; (n * bs) as usize];
            // a block that is only partly overwritten keeps the rest
            let head = b == first && !rel.is_multiple_of(bs);
            let tail = b + n - 1 == last && !(rel + buf.len() as u64).is_multiple_of(bs);
            if head {
                let p = self.plain(&st, b, 1)?;
                pt[..bs as usize].copy_from_slice(&p);
            }
            if tail && !(head && n == 1) {
                let p = self.plain(&st, b + n - 1, 1)?;
                let at = ((n - 1) * bs) as usize;
                pt[at..at + bs as usize].copy_from_slice(&p);
            }
            let from = if b == first { (rel - first * bs) as usize } else { 0 };
            let take = (pt.len() - from).min(buf.len() - done);
            pt[from..from + take].copy_from_slice(&buf[done..done + take]);
            let mut blocks = Vec::with_capacity(n as usize);
            for i in 0..n {
                let sec = (b + i) * g.spb();
                let d = pt[(i * bs) as usize..((i + 1) * bs) as usize].to_vec();
                let t = self.tagger.tag(sec, &d);
                blocks.push((sec, d, t));
            }
            self.commit(&mut st, &blocks)?;
            done += take;
            b += n;
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        self.flush_all()
    }
}

/// The layer of an `integrity` segment of `name`.
pub(super) fn build(
    vg: &Vg,
    name: &str,
    sec: &Section,
    seg_len: u64,
    writable: bool,
    depth: usize,
) -> Result<Box<dyn Layer>> {
    let missing = |what: &str| corrupt_lv(name, format!("it has no {what}"));
    let origin = sec.str("origin").ok_or_else(|| missing("origin"))?;
    let data = Slice::of(vg.build(origin, writable, depth + 1)?)?;
    let (meta, has_meta) = match sec.str("meta_dev") {
        Some(m) => (Slice::of(vg.build(m, writable, depth + 1)?)?, true),
        None => (data.clone(), false),
    };
    let mode = sec.str("mode").and_then(|m| m.bytes().next()).map_or(b'J', |c| c.to_ascii_uppercase());
    if mode == b'I' {
        return Err(FsError::Unsupported(
            "LVM2: dm-integrity inline mode is not supported (the tags live in the integrity metadata of the disk itself, which an image does not hold)".into(),
        ));
    }
    let mut sb = vec![0u8; 512];
    meta.read(0, &mut sb)
        .map_err(|e| eof_or(e, || corrupt_integ("the integrity volume is smaller than its superblock")))?;
    if sb.iter().all(|b| *b == 0) {
        return Err(FsError::Unsupported(
            "LVM2: the dm-integrity superblock was never written (the volume was never activated); its layout depends on the options of that first activation".into(),
        ));
    }
    if &sb[..8] != SB_MAGIC {
        return Err(corrupt_integ("the integrity volume has no dm-integrity superblock"));
    }
    let geo = geometry(&sb, has_meta, data.len, meta.len)?;
    let flags = le32(&sb, 24);
    if sec.int("tag_size").is_some_and(|t| t != geo.tag_size as u64)
        || sec.int("block_size").is_some_and(|b| b != 512u64 << geo.l2spb)
    {
        return Err(corrupt_integ("the dm-integrity superblock does not match the volume group metadata"));
    }
    let hash_name = sec.str("internal_hash").unwrap_or("crc32c");
    let hash = parse_hash(hash_name)
        .ok_or_else(|| FsError::Unsupported(format!("LVM2: dm-integrity internal hash '{hash_name}' is not supported")))?;
    if !selftest() {
        return Err(FsError::Unsupported(format!("LVM2: dm-integrity internal hash '{hash_name}' is not supported")));
    }
    if hash.digest(&[]).len() > geo.tag_size {
        return Err(corrupt_integ("the dm-integrity tag is smaller than the digest of its hash"));
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&sb[48..64]);
    let tagger = Tagger {
        hash,
        tag_size: geo.tag_size,
        salt: (flags & FLAG_FIXED_HMAC != 0).then_some(salt),
        discard_keyed: flags & FLAG_DISCARD_KEYED != 0,
    };
    let provided = geo.provided.checked_mul(512).ok_or_else(|| corrupt_integ("the dm-integrity superblock has an impossible size"))?;
    let bs = 512u64 << geo.l2spb;
    let size = seg_len.min(provided) / bs * bs;
    let l2b = expected_l2b(&geo, sec.int("sectors_per_bit"));
    Ok(Box::new(Integ {
        name: name.to_string(),
        data,
        meta,
        recalc: (flags & FLAG_RECALCULATING != 0).then(|| le64(&sb, 32)),
        geo,
        tagger,
        sb,
        mode,
        size,
        l2b,
        state: Lazy::new(vg.state_key("integ", name)),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn the_hashes_written_here_agree_with_their_published_values() {
        assert!(selftest());
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&sha3(b"", 32)), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        assert_eq!(hex(&Hash::Crc32c.digest(b"123456789")), "839206e3");
        assert_eq!(hex(&Hash::Crct10dif.digest(b"123456789")), "dbd0");
        assert_eq!(hex(&Hash::Sha256.digest(b"abc"))[..8], *"ba7816bf");
    }

    #[test]
    fn a_tag_is_the_hash_of_the_sector_and_the_data_padded_to_the_tag_size() {
        let t = Tagger { hash: Hash::Crc32c, tag_size: 8, salt: None, discard_keyed: false };
        let mut input = 5u64.to_le_bytes().to_vec();
        input.extend_from_slice(&[1, 2, 3]);
        let want = Hash::Crc32c.digest(&input);
        let got = t.tag(5, &[1, 2, 3]);
        assert_eq!(&got[..4], &want[..]);
        assert_eq!(&got[4..], &[0, 0, 0, 0]);
        assert!(t.matches(5, &[1, 2, 3], &got));
        assert!(!t.matches(6, &[1, 2, 3], &got));
        assert!(t.matches(6, &[9], &[DISCARD_FILLER; 8]));
    }

    #[test]
    fn the_bitmap_size_follows_the_kernels_rule() {
        let g = Geo {
            meta_dev: false,
            l2spb: 0,
            l2i: 15,
            tag_size: 4,
            journal_sections: 2,
            entry_size: 24,
            section_entries: 168,
            section_sectors: 176,
            initial_sectors: 360,
            run: 8,
            provided: 1 << 20,
        };
        assert_eq!(expected_l2b(&g, None), 15);
        assert_eq!(expected_l2b(&g, Some(1 << 20)), 20);
        let big = Geo { provided: 1 << 40, ..g };
        // 2 sections of 176 sectors hold 1441792 bits.
        assert!((1u64 << 40 >> (expected_l2b(&big, None))) <= 1_441_792);
    }
}
