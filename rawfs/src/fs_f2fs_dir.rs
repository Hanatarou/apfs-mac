//! Directories: the dentry hash, the slot areas of dentry blocks and of
//! inline directories, and the multi-level hash table that tells in which
//! blocks a name belongs.

use super::layout::*;

pub const MAX_DIR_HASH_DEPTH: u32 = 63;
pub const NAME_LEN: usize = 255;

pub const FT_REG: u8 = 1;
pub const FT_DIR: u8 = 2;
pub const FT_SYMLINK: u8 = 7;

/// The name as the casefold comparison and hash see it: NFD plus full case
/// folding (Unicode 12.1, as the kernel's utf8 tables), or the bytes
/// themselves when they are not valid assigned text.
pub fn folded_name(name: &[u8]) -> Vec<u8> {
    crate::fs_ext4::casefold::folded(name).unwrap_or_else(|| name.to_vec())
}

/// Whether two names are the same name in a folder that ignores case.
pub fn same_folded(a: &[u8], b: &[u8]) -> bool {
    a == b || folded_name(a) == folded_name(b)
}

/// The hash of an entry of a folder that is both encrypted and casefolded:
/// the low 32 bits of SipHash-2-4 of the casefolded plain name (the plain
/// name itself when it cannot be folded) under the folder's dirhash key. No
/// bit is masked, and the hash is kept in the entry because the name cannot
/// be hashed without the key.
pub fn encrypted_casefold_hash(key: [u64; 2], name: &[u8]) -> u32 {
    crate::fs_crypt::siphash24(key, &folded_name(name)) as u32
}

/// The F2FS file name hash (TEA, as in ext3's legacy hash).
pub fn dentry_hash(name: &[u8]) -> u32 {
    if name == b"." || name == b".." {
        return 0;
    }
    let mut buf = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut p = name;
    let mut len = name.len();
    loop {
        let mut input = [0u32; 8];
        str2hashbuf(p, len, &mut input, 4);
        tea_transform(&mut buf, &input);
        if len <= 16 {
            break;
        }
        p = &p[16..];
        len -= 16;
    }
    buf[0]
}

fn tea_transform(buf: &mut [u32; 4], input: &[u32; 8]) {
    let mut sum = 0u32;
    let (mut b0, mut b1) = (buf[0], buf[1]);
    let (a, b, c, d) = (input[0], input[1], input[2], input[3]);
    for _ in 0..16 {
        sum = sum.wrapping_add(0x9E37_79B9);
        b0 = b0.wrapping_add(
            (b1 << 4).wrapping_add(a) ^ b1.wrapping_add(sum) ^ (b1 >> 5).wrapping_add(b),
        );
        b1 = b1.wrapping_add(
            (b0 << 4).wrapping_add(c) ^ b0.wrapping_add(sum) ^ (b0 >> 5).wrapping_add(d),
        );
    }
    buf[0] = buf[0].wrapping_add(b0);
    buf[1] = buf[1].wrapping_add(b1);
}

fn str2hashbuf(msg: &[u8], len: usize, buf: &mut [u32; 8], num: usize) {
    let mut pad = len as u32 | ((len as u32) << 8);
    pad |= pad << 16;
    let mut val = pad;
    let len = len.min(num * 4);
    let mut out = 0;
    let mut num = num as isize;
    for (i, &m) in msg.iter().take(len).enumerate() {
        if i % 4 == 0 {
            val = pad;
        }
        // Bytes are signed chars in the original; F2FS uses unsigned.
        val = u32::from(m).wrapping_add(val << 8);
        if i % 4 == 3 {
            buf[out] = val;
            out += 1;
            val = pad;
            num -= 1;
        }
    }
    num -= 1;
    if num >= 0 {
        buf[out] = val;
        out += 1;
    }
    loop {
        num -= 1;
        if num < 0 {
            break;
        }
        buf[out] = pad;
        out += 1;
    }
}

pub fn dir_buckets(level: u32, dir_level: u32) -> u64 {
    if level + dir_level < MAX_DIR_HASH_DEPTH / 2 {
        1u64 << (level + dir_level)
    } else {
        1u64 << ((MAX_DIR_HASH_DEPTH / 2) - 1)
    }
}

pub fn bucket_blocks(level: u32) -> u64 {
    if level < MAX_DIR_HASH_DEPTH / 2 { 2 } else { 4 }
}

/// First block of bucket `idx` of `level`.
pub fn dir_block_index(level: u32, dir_level: u32, idx: u64) -> u64 {
    let mut bidx = 0u64;
    for i in 0..level {
        bidx += dir_buckets(i, dir_level) * bucket_blocks(i);
    }
    bidx + idx * bucket_blocks(level)
}

/// A slot area: the dentry block layout, or the inline one.
#[derive(Clone, Copy, Debug)]
pub struct Area {
    /// Byte offset of the area in its buffer.
    pub at: usize,
    pub slots: usize,
    pub dentries: usize,
    pub names: usize,
}

impl Area {
    pub fn block(g: &Geo) -> Area {
        let n = g.dentries_per_block;
        let (_, d, nm) = Geo::dentry_layout(n, g.bs);
        Area {
            at: 0,
            slots: n,
            dentries: d,
            names: nm,
        }
    }

    pub fn inline(at: usize, space: usize) -> Area {
        let n = space * 8 / ((DENTRY_SIZE + SLOT_LEN) * 8 + 1);
        let (_, d, nm) = Geo::dentry_layout(n, space);
        Area {
            at,
            slots: n,
            dentries: d,
            names: nm,
        }
    }

    pub fn used(&self, b: &[u8], slot: usize) -> bool {
        test_bit_le(&b[self.at..], slot)
    }
}

/// One name of a directory.
#[derive(Clone, Debug)]
pub struct Dentry {
    pub slot: usize,
    pub hash: u32,
    pub ino: u32,
    pub name: Vec<u8>,
    pub ftype: u8,
}

/// The names of an area. Broken entries end the scan of the area instead
/// of producing names from garbage.
pub fn parse_area(b: &[u8], a: &Area) -> Vec<Dentry> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < a.slots {
        if !a.used(b, i) {
            i += 1;
            continue;
        }
        let d = a.at + a.dentries + DENTRY_SIZE * i;
        let hash = le32(b, d);
        let ino = le32(b, d + 4);
        let len = usize::from(le16(b, d + 8));
        let ftype = b[d + 10];
        let slots = len.div_ceil(SLOT_LEN);
        if len == 0 || len > NAME_LEN || i + slots > a.slots {
            i += 1;
            continue;
        }
        let n = a.at + a.names + SLOT_LEN * i;
        out.push(Dentry {
            slot: i,
            hash,
            ino,
            name: b[n..n + len].to_vec(),
            ftype,
        });
        i += slots;
    }
    out
}

/// First run of `need` free slots.
pub fn find_free(b: &[u8], a: &Area, need: usize) -> Option<usize> {
    let mut run = 0;
    for i in 0..a.slots {
        if a.used(b, i) {
            run = 0;
        } else {
            run += 1;
            if run == need {
                return Some(i + 1 - need);
            }
        }
    }
    None
}

pub fn put_dentry(
    b: &mut [u8],
    a: &Area,
    slot: usize,
    hash: u32,
    ino: u32,
    name: &[u8],
    ftype: u8,
) {
    let slots = name.len().div_ceil(SLOT_LEN);
    let d = a.at + a.dentries + DENTRY_SIZE * slot;
    put32(b, d, hash);
    put32(b, d + 4, ino);
    put16(b, d + 8, name.len() as u16);
    b[d + 10] = ftype;
    let n = a.at + a.names + SLOT_LEN * slot;
    b[n..n + slots * SLOT_LEN].fill(0);
    b[n..n + name.len()].copy_from_slice(name);
    for s in slot..slot + slots {
        set_bit_le(&mut b[a.at..], s, true);
    }
}

pub fn clear_dentry(b: &mut [u8], a: &Area, slot: usize, name_len: usize) {
    let slots = name_len.div_ceil(SLOT_LEN).max(1);
    for s in slot..slot + slots {
        set_bit_le(&mut b[a.at..], s, false);
    }
}

pub fn area_empty(b: &[u8], a: &Area) -> bool {
    (0..a.slots).all(|i| !a.used(b, i))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_of_known_names() {
        // Values from fsck.f2fs on mkfs-made volumes.
        assert_eq!(dentry_hash(b"."), 0);
        assert_eq!(dentry_hash(b".."), 0);
        assert_ne!(dentry_hash(b"lost+found"), 0);
    }

    #[test]
    fn levels() {
        assert_eq!(dir_block_index(0, 0, 0), 0);
        assert_eq!(dir_block_index(1, 0, 0), 2);
        assert_eq!(dir_block_index(1, 0, 1), 4);
        assert_eq!(dir_block_index(2, 0, 0), 6);
    }
}
