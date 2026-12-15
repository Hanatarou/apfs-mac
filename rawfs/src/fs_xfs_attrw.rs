//! Attribute changes: the whole attribute fork is written again from the
//! list of attributes, in the smallest form that holds it (shortform in
//! the inode, one leaf block, or a node over several leaves), with large
//! values in remote blocks.

use super::Vol;
use super::alloc::Owner;
use super::attr::*;
use super::bmap::bmdr_maxrecs;
use super::dir::{DA_NODE_MAGIC, DA3_NODE_MAGIC};
use super::inode::*;
use super::log::Blft;
use super::util::*;
use crate::fs_core::{FsError, Result};

/// Largest attribute value.
pub const MAX_VALUE: usize = 65536;

/// Smallest data fork kept next to an attribute fork in blocks.
const MIN_DFORK: usize = 40;
/// Smallest attribute fork kept next to the data fork when the attributes
/// live in blocks: room for a few extent records.
const MIN_AFORK: usize = 40;

/// One attribute as stored in a leaf: hash, local or remote.
struct LeafEnt {
    hash: u32,
    attr: Attr,
    /// First logical block of the remote value.
    remote: Option<u64>,
}

impl LeafEnt {
    fn size(&self) -> usize {
        if self.remote.is_some() {
            (11 + self.attr.name.len()).next_multiple_of(4)
        } else {
            (3 + self.attr.name.len() + self.attr.value.len()).next_multiple_of(4)
        }
    }
}

/// Bytes the data fork needs with its current content.
pub fn dfork_need(i: &Inode) -> usize {
    let n = match i.format() {
        FMT_DEV => 8,
        FMT_LOCAL => (i.size() as usize).next_multiple_of(8),
        FMT_EXTENTS => i.nextents() as usize * 16,
        FMT_BTREE => 4 + usize::from(be16(i.dfork(), 2)) * 16,
        _ => i.dfork_size(),
    };
    n.max(8)
}

/// The least room (bytes, a multiple of 8) the attribute fork of an inode
/// needs for `attrs`: the shortform fork when every entry can be one, else
/// the extent record of a leaf block and some slack.
pub fn min_attr_room(attrs: &[Attr]) -> usize {
    let sf_ok = attrs
        .iter()
        .all(|a| a.value.len() < 256 && a.name.len() < 256)
        && attrs.len() < 256;
    if sf_ok {
        let sz = 4 + attrs
            .iter()
            .map(|a| 3 + a.name.len() + a.value.len())
            .sum::<usize>();
        sz.next_multiple_of(8).min(MIN_AFORK)
    } else {
        MIN_AFORK
    }
}

impl Vol {
    /// Writes `attrs` as the attribute fork of `i` (the caller writes the
    /// inode back).
    pub fn attr_store(&mut self, i: &mut Inode, attrs: Vec<Attr>) -> Result<()> {
        // Free what the fork uses now.
        let old_map = self.fork_map(i, true)?;
        let mut freed = 0u64;
        for e in &old_map {
            let o = Owner::attr(i.ino, e.off);
            self.defer_free(e.block, e.len, o, false);
            freed += e.len;
        }
        i.set_nblocks(i.nblocks().saturating_sub(freed));
        self.free_bmbt(i, true)?;
        let literal = i.literal_size();
        if i.has_attr_fork() {
            i.afork_mut().fill(0);
        }
        i.set_anextents(0);
        if attrs.is_empty() {
            self.set_forkoff(i, 0)?;
            i.set_aformat(FMT_EXTENTS);
            return Ok(());
        }
        // The first attribute fork of a volume sets the feature bits the
        // kernel sets (attribute, attr2).
        self.sb_note_attr_fork()?;
        // A data fork that leaves no room for the attributes is made smaller
        // (a block map root pushed down into a block, a short folder turned
        // into a block folder).
        self.attr_room(i, min_attr_room(&attrs))?;
        let dneed = dfork_need(i);
        if self.attr_shortform(i, &attrs, dneed, literal)? {
            return Ok(());
        }
        self.attr_blocks(i, attrs, dneed, literal)
    }

    /// Stores the attributes in the inode when every entry fits and the fork
    /// has room; false when they need blocks.
    fn attr_shortform(
        &mut self,
        i: &mut Inode,
        attrs: &[Attr],
        dneed: usize,
        literal: usize,
    ) -> Result<bool> {
        let sf_size = 4 + attrs
            .iter()
            .map(|a| 3 + a.name.len() + a.value.len())
            .sum::<usize>();
        let sf_ok = attrs
            .iter()
            .all(|a| a.value.len() < 256 && a.name.len() < 256)
            && attrs.len() < 256;
        if sf_ok {
            let need = sf_size.next_multiple_of(8);
            let keep = i.has_attr_fork() && i.forkoff() >= dneed && literal - i.forkoff() >= need;
            let fo = if keep {
                i.forkoff()
            } else {
                literal.saturating_sub(need) / 8 * 8
            };
            if fo >= dneed && fo > 0 && literal - fo >= need {
                self.set_forkoff(i, fo)?;
                i.set_aformat(FMT_LOCAL);
                let f = i.afork_mut();
                f.fill(0);
                put16(f, 0, sf_size as u16);
                f[2] = attrs.len() as u8;
                let mut at = 4;
                for a in attrs {
                    f[at] = a.name.len() as u8;
                    f[at + 1] = a.value.len() as u8;
                    f[at + 2] = a.ns;
                    f[at + 3..at + 3 + a.name.len()].copy_from_slice(&a.name);
                    let v = at + 3 + a.name.len();
                    f[v..v + a.value.len()].copy_from_slice(&a.value);
                    at = v + a.value.len();
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Stores the attributes in blocks: a leaf (or leaves under a node), and
    /// the values that do not fit a leaf in blocks of their own.
    fn attr_blocks(
        &mut self,
        i: &mut Inode,
        attrs: Vec<Attr>,
        dneed: usize,
        literal: usize,
    ) -> Result<()> {
        let crc = self.sb.crc();
        // Blocks: the fork gets about half of the literal area.
        let fo = if i.has_attr_fork() && i.aformat() != FMT_LOCAL && i.forkoff() >= dneed {
            i.forkoff()
        } else {
            dneed
                .max(MIN_DFORK)
                .max(literal / 2 / 8 * 8)
                .next_multiple_of(8)
        };
        if fo >= literal || literal - fo < 40 {
            return Err(FsError::WriteRefused(
                "no room for an attribute fork in the inode".into(),
            ));
        }
        self.set_forkoff(i, fo)?;
        i.set_aformat(FMT_EXTENTS);
        let bs = self.sb.bs();
        let hdr = leaf_hdr(crc);
        // Local values when they fit well in a leaf, remote otherwise.
        let local_max = bs / 2 + bs / 4;
        let ci = self.sb.has_ascii_ci();
        let mut ents: Vec<LeafEnt> = attrs
            .into_iter()
            .map(|a| LeafEnt {
                hash: super::pptr::attr_hash(ci, &a),
                remote: None,
                attr: a,
            })
            .collect();
        ents.sort_by_key(|e| e.hash);
        let space = self.sb.rmt_space();
        let mut next_rmt = 0u64;
        let mut rmt_blocks = Vec::new(); // (logical block, entry index)
        for (k, e) in ents.iter_mut().enumerate() {
            if (3 + e.attr.name.len() + e.attr.value.len()).next_multiple_of(4) >= local_max {
                let n = e.attr.value.len().div_ceil(space).max(1) as u64;
                e.remote = Some(next_rmt);
                rmt_blocks.push((next_rmt, k));
                next_rmt += n;
            }
        }
        // Leaves.
        let mut leaves: Vec<Vec<usize>> = vec![Vec::new()];
        let mut used = 0usize;
        for (k, e) in ents.iter().enumerate() {
            let cur = leaves.last().expect("one");
            if hdr + (cur.len() + 1) * 8 + used + e.size() > bs {
                leaves.push(Vec::new());
                used = 0;
            }
            used += e.size();
            leaves.last_mut().expect("one").push(k);
        }
        let node = leaves.len() > 1;
        let nh = if crc { 64 } else { 16 };
        if node && nh + leaves.len() * 8 > bs {
            return Err(FsError::WriteRefused(
                "too many attributes for one node".into(),
            ));
        }
        // Logical layout: [node], leaves, remote values.
        let first_leaf = u64::from(node);
        let rmt_base = first_leaf + leaves.len() as u64;
        for e in ents.iter_mut() {
            if let Some(r) = e.remote.as_mut() {
                *r += rmt_base;
            }
        }
        let total = rmt_base + next_rmt;
        let agno = self.sb.ino_agno(i.ino);
        let runs = self.alloc_data(agno, total, i.ino, 0, true)?;
        let mut map = Vec::new();
        let mut off = 0u64;
        for (fsb, len) in runs {
            map.push(Extent {
                off,
                block: fsb,
                len,
                unwritten: false,
            });
            off += len;
        }
        let phys = |lb: u64| -> u64 {
            let e = map
                .iter()
                .find(|e| e.off <= lb && lb < e.off + e.len)
                .expect("mapped");
            e.block + (lb - e.off)
        };
        let uuid = self.sb.meta_uuid;
        let ino = i.ino;
        // Leaf blocks.
        let leaf_magic = if crc {
            ATTR3_LEAF_MAGIC
        } else {
            ATTR_LEAF_MAGIC
        };
        let mut last_hashes = Vec::new();
        for (li, members) in leaves.iter().enumerate() {
            let lb = first_leaf + li as u64;
            let mut b = vec![0u8; bs];
            if node {
                let forw = if li + 1 < leaves.len() {
                    (lb + 1) as u32
                } else {
                    0
                };
                let back = if li > 0 { (lb - 1) as u32 } else { 0 };
                put32(&mut b, 0, forw);
                put32(&mut b, 4, back);
            }
            put16(&mut b, 8, leaf_magic);
            let (cnt, ub, fu, fm) = if crc {
                (56, 58, 60, 64)
            } else {
                (12, 14, 16, 20)
            };
            put16(&mut b, cnt, members.len() as u16);
            let mut top = bs;
            let mut usedb = 0;
            for (n, &k) in members.iter().enumerate() {
                let e = &ents[k];
                let sz = e.size();
                top -= sz;
                usedb += sz;
                let at = hdr + n * 8;
                put32(&mut b, at, e.hash);
                put16(&mut b, at + 4, top as u16);
                let a = &e.attr;
                match e.remote {
                    None => {
                        b[at + 6] = a.ns | ATTR_LOCAL;
                        put16(&mut b, top, a.value.len() as u16);
                        b[top + 2] = a.name.len() as u8;
                        b[top + 3..top + 3 + a.name.len()].copy_from_slice(&a.name);
                        let v = top + 3 + a.name.len();
                        b[v..v + a.value.len()].copy_from_slice(&a.value);
                    }
                    Some(r) => {
                        b[at + 6] = a.ns;
                        put32(&mut b, top, r as u32);
                        put32(&mut b, top + 4, a.value.len() as u32);
                        b[top + 8] = a.name.len() as u8;
                        b[top + 9..top + 9 + a.name.len()].copy_from_slice(&a.name);
                    }
                }
            }
            put16(&mut b, ub, usedb as u16);
            put16(&mut b, fu, top as u16);
            let base = hdr + members.len() * 8;
            put16(&mut b, fm, base as u16);
            put16(&mut b, fm + 2, (top - base) as u16);
            last_hashes.push(members.last().map_or(0, |&k| ents[k].hash));
            let fsb = phys(lb);
            let off = self.sb.fsb_to_byte(fsb);
            if crc {
                put64(&mut b, 16, off >> 9);
                b[32..48].copy_from_slice(&uuid);
                put64(&mut b, 48, ino);
            }
            *self.tnew(off, bs, Blft::AttrLeaf)? = b;
        }
        if node {
            let mut b = vec![0u8; bs];
            put16(&mut b, 8, if crc { DA3_NODE_MAGIC } else { DA_NODE_MAGIC });
            let cnt = nh - if crc { 8 } else { 4 };
            put16(&mut b, cnt, leaves.len() as u16);
            put16(&mut b, cnt + 2, 1);
            for (k, h) in last_hashes.iter().enumerate() {
                put32(&mut b, nh + k * 8, *h);
                put32(&mut b, nh + k * 8 + 4, (first_leaf + k as u64) as u32);
            }
            let off = self.sb.fsb_to_byte(phys(0));
            if crc {
                put64(&mut b, 16, off >> 9);
                b[32..48].copy_from_slice(&uuid);
                put64(&mut b, 48, ino);
            }
            *self.tnew(off, bs, Blft::DaNode)? = b;
        }
        self.write_remote_values(&ents, &rmt_blocks, rmt_base, &phys, i.ino)?;
        i.set_nblocks(i.nblocks() + total);
        self.store_map(i, &map, true)
    }

    /// The remote attribute values, one buffer per block (with a header of
    /// its own on V5).
    fn write_remote_values(
        &mut self,
        ents: &[LeafEnt],
        rmt_blocks: &[(u64, usize)],
        rmt_base: u64,
        phys: &dyn Fn(u64) -> u64,
        ino: u64,
    ) -> Result<()> {
        let crc = self.sb.crc();
        let bs = self.sb.bs();
        let space = self.sb.rmt_space();
        let uuid = self.sb.meta_uuid;
        for &(lb0, k) in rmt_blocks {
            let v = &ents[k].attr.value;
            let lb0 = lb0 + rmt_base;
            if !crc {
                for (n, chunk) in v.chunks(bs).enumerate() {
                    let off = self.sb.fsb_to_byte(phys(lb0 + n as u64));
                    let b = self.tnew(off, bs, Blft::AttrRmt)?;
                    b[..chunk.len()].copy_from_slice(chunk);
                }
                continue;
            }
            let nblk = v.len().div_ceil(space).max(1);
            for n in 0..nblk {
                let s = n * space;
                let chunk = &v[s.min(v.len())..(s + space).min(v.len())];
                let off = self.sb.fsb_to_byte(phys(lb0 + n as u64));
                let mut b = vec![0u8; bs];
                put32(&mut b, 0, ATTR3_RMT_MAGIC);
                put32(&mut b, 4, s as u32);
                put32(&mut b, 8, chunk.len() as u32);
                b[16..32].copy_from_slice(&uuid);
                put64(&mut b, 32, ino);
                put64(&mut b, 40, off >> 9);
                b[56..56 + chunk.len()].copy_from_slice(chunk);
                *self.tnew(off, bs, Blft::AttrRmt)? = b;
            }
        }
        Ok(())
    }

    /// Moves the boundary between the forks to `fo` bytes (0: no attribute
    /// fork). The data fork's content must fit; a BMBT root is laid out
    /// again for its new size.
    pub fn set_forkoff(&mut self, i: &mut Inode, fo: usize) -> Result<()> {
        let old_size = i.dfork_size();
        let new_size = if fo == 0 { i.literal_size() } else { fo };
        if !fo.is_multiple_of(8) || fo >= i.literal_size() || dfork_need(i) > new_size {
            return Err(FsError::WriteRefused(
                "the inode has no room for both forks".into(),
            ));
        }
        let old = i.dfork().to_vec();
        if fo == 0 && i.has_attr_fork() {
            i.afork_mut().fill(0);
        }
        i.set_forkoff_bytes(fo);
        let mut d = vec![0u8; new_size];
        if i.format() == FMT_BTREE && old_size != new_size {
            let n = usize::from(be16(&old, 2));
            let om = bmdr_maxrecs(old_size);
            let nm = bmdr_maxrecs(new_size);
            if n > nm {
                return Err(FsError::WriteRefused(
                    "the inode has no room for both forks".into(),
                ));
            }
            d[..4].copy_from_slice(&old[..4]);
            for k in 0..n {
                d[4 + k * 8..12 + k * 8].copy_from_slice(&old[4 + k * 8..12 + k * 8]);
                let (po, pn) = (4 + om * 8 + k * 8, 4 + nm * 8 + k * 8);
                d[pn..pn + 8].copy_from_slice(&old[po..po + 8]);
            }
        } else {
            let n = old.len().min(new_size);
            d[..n].copy_from_slice(&old[..n]);
        }
        i.dfork_mut().copy_from_slice(&d);
        Ok(())
    }
}
