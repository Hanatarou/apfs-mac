//! fs_zfs_rz — the RAID-Z family below the pool layer: the GF(2^8) parity
//! math (P, Q, R), the generic reconstruction of a stripe row with up to
//! three lost columns, the dRAID geometry (fixed permutation maps, groups,
//! rows, distributed spares; `vdev_draid.c`) and the row maps of an
//! expanded RAID-Z vdev (`vdev_raidz_map_alloc_expanded`).
//!
//! Everything here is pure arithmetic over byte offsets: the pool layer
//! supplies the leaf reads, the writer the leaf writes.

use std::sync::OnceLock;

use super::hash;
use super::nvlist::NvList;
use super::pool::{corrupt, unsupported};
use crate::fs_core::Result;

/// Height of a dRAID row: 16 MiB (`VDEV_DRAID_ROWHEIGHT`).
pub const DRAID_ROWHEIGHT: u64 = 16 << 20;
/// The seed that every dRAID permutation generator starts with.
const DRAID_SEED: u64 = 0xd7a1_d5ee_d;
/// Reserved boot area before the allocatable space (`VDEV_BOOT_SIZE`).
pub const BOOT_SIZE: u64 = 7 << 19;
/// Bit set in a leaf offset to read the scratch copy of an expansion.
pub const SCRATCH_BIT: u64 = 1 << 63;

// ---- GF(2^8), polynomial 0x11d, generator 2 -----------------------------------

struct Gf {
    exp: [u8; 512],
    log: [u8; 256],
}

fn gf() -> &'static Gf {
    static GF: OnceLock<Gf> = OnceLock::new();
    GF.get_or_init(|| {
        let mut g = Gf {
            exp: [0; 512],
            log: [0; 256],
        };
        let mut x: u16 = 1;
        for i in 0..255 {
            g.exp[i] = x as u8;
            g.log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            g.exp[i] = g.exp[i - 255];
        }
        g
    })
}

pub fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let g = gf();
    g.exp[g.log[a as usize] as usize + g.log[b as usize] as usize]
}

fn gf_inv(a: u8) -> u8 {
    let g = gf();
    g.exp[255 - g.log[a as usize] as usize]
}

/// Coefficient of data column `j` (of `n`) in parity `p` (0 = P, 1 = Q,
/// 2 = R): `(2^p)^(n - 1 - j)`.
fn coef(p: usize, n: usize, j: usize) -> u8 {
    let e = (n - 1 - j) * p;
    gf().exp[e % 255]
}

/// Inverts a square matrix over GF(2^8) (None when singular).
fn invert(m: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let k = m.len();
    let mut a: Vec<Vec<u8>> = m.to_vec();
    let mut inv: Vec<Vec<u8>> = (0..k)
        .map(|i| (0..k).map(|j| u8::from(i == j)).collect())
        .collect();
    for c in 0..k {
        let piv = (c..k).find(|&r| a[r][c] != 0)?;
        a.swap(c, piv);
        inv.swap(c, piv);
        let d = gf_inv(a[c][c]);
        for j in 0..k {
            a[c][j] = gf_mul(a[c][j], d);
            inv[c][j] = gf_mul(inv[c][j], d);
        }
        for r in 0..k {
            if r != c && a[r][c] != 0 {
                let f = a[r][c];
                for j in 0..k {
                    let (x, y) = (gf_mul(f, a[c][j]), gf_mul(f, inv[c][j]));
                    a[r][j] ^= x;
                    inv[r][j] ^= y;
                }
            }
        }
    }
    Some(inv)
}

/// Computes the `np` parity columns of one row from its data columns
/// (each shorter than `psz` is zero extended).
pub fn parity(np: usize, psz: usize, data: &[&[u8]]) -> Vec<Vec<u8>> {
    let n = data.len();
    let mut out = vec![vec![0u8; psz]; np];
    for (j, d) in data.iter().enumerate() {
        for (p, o) in out.iter_mut().enumerate() {
            let c = coef(p, n, j);
            for (i, &x) in d.iter().take(psz).enumerate() {
                o[i] ^= if c == 1 { x } else { gf_mul(c, x) };
            }
        }
    }
    out
}

// ---- rows ---------------------------------------------------------------------

/// One column of a stripe row.
#[derive(Clone, Debug)]
pub struct Col {
    /// Child index of the vdev that holds the column.
    pub dev: usize,
    /// Byte offset on the child (before the label area is added).
    pub off: u64,
    /// Bytes of the column that matter (data bytes of a data column, the
    /// whole column of a parity column; 0 for a phantom data column).
    pub size: usize,
    /// Position of a data column's bytes in the block.
    pub at: usize,
    /// Read the copy that an interrupted expansion left in the scratch area.
    pub scratch: bool,
}

/// A stripe row: `nparity` parity columns, then the data columns. Parity
/// covers `psz` bytes; shorter or phantom data columns count as zeros.
#[derive(Clone, Debug)]
pub struct Row {
    pub nparity: usize,
    pub psz: usize,
    pub cols: Vec<Col>,
}

/// Reads one column from a child: (child, offset, buffer). The offset has
/// [`SCRATCH_BIT`] set for a column that is read from the scratch area.
pub type Leaf<'a> = &'a dyn Fn(usize, u64, &mut [u8]) -> Result<()>;

fn leaf_read(leaf: Leaf, c: &Col, buf: &mut [u8]) -> Result<()> {
    let off = if c.scratch { c.off | SCRATCH_BIT } else { c.off };
    leaf(c.dev, off, buf)
}

/// Rebuilds the data columns `bad` of one row in `buf` from the parity
/// columns that are present. False when there is not enough parity.
fn solve_row(row: &Row, bad: &[usize], par: &[Option<Vec<u8>>], buf: &mut [u8]) -> bool {
    let k = bad.len();
    if k == 0 {
        return true;
    }
    let avail: Vec<usize> = (0..row.nparity)
        .filter(|&p| par.get(p).is_some_and(|x| x.is_some()))
        .take(k)
        .collect();
    if avail.len() < k {
        return false;
    }
    let n = row.cols.len() - row.nparity;
    let psz = row.psz;
    let mut syn: Vec<Vec<u8>> = avail
        .iter()
        .map(|&p| par[p].clone().unwrap_or_default())
        .collect();
    for s in syn.iter_mut() {
        s.resize(psz, 0);
    }
    for j in 0..n {
        let col = &row.cols[row.nparity + j];
        if bad.contains(&j) || col.size == 0 {
            continue;
        }
        let Some(data) = buf.get(col.at..col.at + col.size) else {
            return false;
        };
        for (si, &p) in avail.iter().enumerate() {
            let c = coef(p, n, j);
            for (i, &x) in data.iter().take(psz).enumerate() {
                syn[si][i] ^= gf_mul(c, x);
            }
        }
    }
    let m: Vec<Vec<u8>> = avail
        .iter()
        .map(|&p| bad.iter().map(|&j| coef(p, n, j)).collect())
        .collect();
    let Some(inv) = invert(&m) else {
        return false;
    };
    for (ci, &j) in bad.iter().enumerate() {
        let col = &row.cols[row.nparity + j];
        if col.size == 0 {
            continue;
        }
        let Some(out) = buf.get_mut(col.at..col.at + col.size) else {
            return false;
        };
        for (i, o) in out.iter_mut().enumerate().take(psz) {
            let mut v = 0u8;
            for r in 0..k {
                v ^= gf_mul(inv[ci][r], syn[r][i]);
            }
            *o = v;
        }
    }
    true
}

/// Attempts the checksum-error search tries before giving up.
const MAX_ATTEMPTS: usize = 4000;

/// Reads a block laid out as `rows` (`total` bytes): the data columns first,
/// then, when a column is unreadable or the checksum (`good`) fails, the
/// parity columns to rebuild what is missing or wrong.
pub fn read_rows(
    rows: &[Row],
    total: usize,
    leaf: Leaf,
    good: &dyn Fn(&[u8]) -> bool,
) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; total];
    let mut missing: Vec<(usize, usize)> = Vec::new();
    for (ri, row) in rows.iter().enumerate() {
        if row.nparity == 0 || row.cols.len() <= row.nparity {
            return Err(corrupt("a stripe row without data columns"));
        }
        for (j, col) in row.cols[row.nparity..].iter().enumerate() {
            if col.size == 0 {
                continue;
            }
            let Some(dst) = buf.get_mut(col.at..col.at + col.size) else {
                return Err(corrupt("a stripe column outside its block"));
            };
            if leaf_read(leaf, col, dst).is_err() {
                missing.push((ri, j));
            }
        }
    }
    if missing.is_empty() && good(&buf) {
        return Ok(buf);
    }
    // Parity of every row, where it can be read.
    let par: Vec<Vec<Option<Vec<u8>>>> = rows
        .iter()
        .map(|row| {
            row.cols[..row.nparity]
                .iter()
                .map(|c| {
                    let mut v = vec![0u8; c.size];
                    leaf_read(leaf, c, &mut v).ok().map(|_| v)
                })
                .collect()
        })
        .collect();
    if !missing.is_empty() {
        for (ri, row) in rows.iter().enumerate() {
            let bad: Vec<usize> = missing
                .iter()
                .filter(|(r, _)| *r == ri)
                .map(|(_, j)| *j)
                .collect();
            if !solve_row(row, &bad, &par[ri], &mut buf) {
                return Err(unsupported(
                    "stripe with more devices missing than the vdev has parity",
                ));
            }
        }
        if good(&buf) {
            return Ok(buf);
        }
        return Err(corrupt("checksum mismatch after rebuilding a stripe"));
    }
    // Nothing failed to read, yet the checksum is wrong: some device
    // returned bad bytes. Assume up to `nparity` devices did.
    let original = buf.clone();
    let mut devs: Vec<usize> = rows
        .iter()
        .flat_map(|r| r.cols[r.nparity..].iter().filter(|c| c.size > 0).map(|c| c.dev))
        .collect();
    devs.sort_unstable();
    devs.dedup();
    let maxk = rows.iter().map(|r| r.nparity).min().unwrap_or(1).min(3);
    let mut attempts = 0usize;
    let try_set = |set: &[usize], buf: &mut Vec<u8>| -> Option<bool> {
        buf.copy_from_slice(&original);
        for (ri, row) in rows.iter().enumerate() {
            let bad: Vec<usize> = row.cols[row.nparity..]
                .iter()
                .enumerate()
                .filter(|(_, c)| c.size > 0 && set.contains(&c.dev))
                .map(|(j, _)| j)
                .collect();
            if !solve_row(row, &bad, &par[ri], buf) {
                return None;
            }
        }
        Some(good(buf))
    };
    for k in 1..=maxk {
        let mut idx: Vec<usize> = (0..k).collect();
        if devs.len() < k {
            break;
        }
        loop {
            let set: Vec<usize> = idx.iter().map(|&i| devs[i]).collect();
            attempts += 1;
            if try_set(&set, &mut buf) == Some(true) {
                return Ok(buf);
            }
            if attempts >= MAX_ATTEMPTS {
                return Err(corrupt("stripe checksum mismatch"));
            }
            if !next_comb(&mut idx, devs.len()) {
                break;
            }
        }
    }
    Err(corrupt("stripe checksum mismatch"))
}

/// Advances `idx` (a combination of `idx.len()` out of `n`) to the next one.
fn next_comb(idx: &mut [usize], n: usize) -> bool {
    let k = idx.len();
    let mut i = k;
    while i > 0 {
        i -= 1;
        if idx[i] < n - k + i {
            idx[i] += 1;
            for j in i + 1..k {
                idx[j] = idx[j - 1] + 1;
            }
            return true;
        }
    }
    false
}

// ---- plain and expanded RAID-Z row maps ------------------------------------------

/// The single row of a RAID-Z block that was never reflowed
/// (`vdev_raidz_map_alloc`): parity columns first, then data columns whose
/// bytes follow each other in the block.
pub fn raidz_plain_row(offset: u64, size: u64, ashift: u32, dcols: u64, nparity: u64) -> Row {
    let cols = super::pool::raidz_map(offset, size, ashift, dcols, nparity);
    let np = nparity as usize;
    let psz = cols.first().map_or(0, |c| c.size as usize);
    let mut at = 0usize;
    let mut out = Vec::with_capacity(cols.len());
    for (i, c) in cols.iter().enumerate() {
        out.push(Col {
            dev: c.dev as usize,
            off: c.offset,
            size: c.size as usize,
            at: if i >= np { at } else { 0 },
            scratch: false,
        });
        if i >= np {
            at += c.size as usize;
        }
    }
    Row {
        nparity: np,
        psz,
        cols: out,
    }
}

/// The state of an expanding RAID-Z vdev (or one that was expanded).
#[derive(Clone, Debug, Default)]
pub struct Expand {
    /// Transaction groups in which expansions completed, ascending.
    pub txgs: Vec<u64>,
    /// A reflow is in progress (`raidz_expanding` in the vdev config).
    pub expanding: bool,
}

impl Expand {
    /// The logical (stripe) width of blocks born in `txg`
    /// (`vdev_raidz_get_logical_width`).
    pub fn width_at(&self, physical: u64, txg: u64) -> u64 {
        let n = self.txgs.len() as u64;
        let dec = u64::from(self.expanding);
        let original = physical.saturating_sub(n + dec);
        // The expansion that finished last has the physical width (less one
        // while another reflow runs); each earlier one a column less.
        let mut width = original;
        for (i, &t) in self.txgs.iter().enumerate() {
            if t <= txg {
                width = physical.saturating_sub((n - 1 - i as u64) + dec);
            }
        }
        width
    }

    /// The width the vdev was created with (what its deflate ratio uses).
    pub fn original_width(&self, physical: u64) -> u64 {
        physical.saturating_sub(self.txgs.len() as u64 + u64::from(self.expanding))
    }
}

/// Where the reflow of an expanding vdev stands, from the uberblock.
#[derive(Clone, Copy, Debug)]
pub struct Reflow {
    /// Everything before this byte offset was moved to the new layout.
    pub synced: u64,
    /// The scratch area holds the first rows (`RRSS_SCRATCH_VALID`).
    pub scratch: bool,
}

impl Reflow {
    /// Decodes `ub_raidz_reflow_info`.
    pub fn from_info(info: u64) -> Reflow {
        Reflow {
            synced: (info & ((1u64 << 55) - 1)) << 9,
            scratch: (info >> 55) == 1,
        }
    }
}

/// The rows of a block on a RAID-Z vdev whose logical width differs from its
/// physical one (`vdev_raidz_map_alloc_expanded`). `reflow` is None when no
/// reflow is in progress.
pub fn raidz_expanded_rows(
    offset: u64,
    size: u64,
    ashift: u32,
    physical: u64,
    logical: u64,
    nparity: u64,
    reflow: Option<Reflow>,
) -> Result<Vec<Row>> {
    if nparity == 0 || logical <= nparity || logical > physical || physical > 255 {
        return Err(corrupt("a RAID-Z vdev with an impossible width"));
    }
    let s = size >> ashift;
    let q = s / (logical - nparity);
    let r = s - q * (logical - nparity);
    let bc = if r == 0 { 0 } else { r + nparity };
    let tot = s + nparity * (q + u64::from(r != 0));
    let nrows = tot.div_ceil(logical);
    let cols = tot.min(logical);
    if nrows == 0 || nrows > 1 << 20 {
        return Err(corrupt("a RAID-Z block with an impossible size"));
    }
    let (synced, scratch) = match reflow {
        Some(r) => (r.synced, r.scratch),
        None => (u64::MAX, false),
    };
    let sector = 1usize << ashift;
    let mut out = Vec::with_capacity(nrows as usize);
    for row in 0..nrows {
        let b = (offset >> ashift) + row * logical;
        let mut row_phys = physical;
        let mut row_scratch = false;
        if synced != u64::MAX && b + cols > synced >> ashift {
            row_phys -= 1;
        } else if scratch {
            row_scratch = true;
        }
        let mut child = b % row_phys;
        let mut child_off = (b / row_phys) << ashift;
        let mut v = Vec::with_capacity(cols as usize);
        for c in 0..cols {
            if child >= row_phys {
                child -= row_phys;
                child_off += 1 << ashift;
            }
            let off = child_off;
            let (size_b, at) = if c < nparity {
                (sector, 0)
            } else if row == nrows - 1 && bc != 0 && c >= bc {
                (0, 0)
            } else {
                let dc = c - nparity;
                let o = if c < bc || r == 0 {
                    dc * nrows + row
                } else {
                    r * nrows + (dc - r) * (nrows - 1) + row
                };
                if o >= s {
                    return Err(corrupt("a RAID-Z column outside its block"));
                }
                (sector, (o as usize) << ashift)
            };
            v.push(Col {
                dev: child as usize,
                off,
                size: size_b,
                at,
                scratch: row_scratch,
            });
            child += 1;
        }
        if nparity == 1 && v.len() > 1 && offset & (1 << 20) != 0 {
            let (d0, o0) = (v[0].dev, v[0].off);
            v[0].dev = v[1].dev;
            v[0].off = v[1].off;
            v[1].dev = d0;
            v[1].off = o0;
        }
        out.push(Row {
            nparity: nparity as usize,
            psz: sector,
            cols: v,
        });
    }
    Ok(out)
}
/// `draid_maps` of vdev_draid.c: (children, nperms, seed, checksum), children 2..=255.
pub const DRAID_MAPS: [(u16, u16, u64, u64); 254] = [
    (2, 256, 0x89ef3dabbcc7de37, 0x00000000433d433d),
    (3, 256, 0x89a57f3de98121b4, 0x00000000bcd8b7b5),
    (4, 256, 0xc9ea9ec82340c885, 0x00000001819d7c69),
    (5, 256, 0xf46733b7f4d47dfd, 0x00000002a1648d74),
    (6, 256, 0x88c3c62d8585b362, 0x00000003d3b0c2c4),
    (7, 256, 0x3a65d809b4d1b9d5, 0x000000055c4183ee),
    (8, 256, 0xe98930e3c5d2e90a, 0x00000006edfb0329),
    (9, 256, 0x5a5430036b982ccb, 0x00000008ceaf6934),
    (10, 256, 0x92bf389e9eadac74, 0x0000000b26668c09),
    (11, 256, 0x74ccebf1dcf3ae80, 0x0000000dd691358c),
    (12, 256, 0x8847e41a1a9f5671, 0x00000010a0c63c8e),
    (13, 256, 0x7481b56debf0e637, 0x0000001424121fe4),
    (14, 256, 0x559b8c44065f8967, 0x00000016ab2ff079),
    (15, 256, 0x34c49545a2ee7f01, 0x0000001a6028efd6),
    (16, 256, 0xb85f4fa81a7698f7, 0x0000001e95ff5e66),
    (17, 256, 0x6353e47b7e47aba0, 0x00000021a81fa0fe),
    (18, 256, 0xaa549746b1cbb81c, 0x00000026f02494c9),
    (19, 256, 0x892e343f2f31d690, 0x00000029eb392835),
    (20, 256, 0x76914824db98cc3f, 0x0000003004f31a7c),
    (21, 256, 0x4b3cbabf9cfb1d0f, 0x00000036363a2408),
    (22, 256, 0xf45c77abb4f035d4, 0x00000038dd0f3e84),
    (23, 256, 0x5e18bd7f3fd4baf4, 0x0000003f0660391f),
    (24, 256, 0xa7b3a4d285d6503b, 0x000000443dfc9ff6),
    (25, 256, 0x56ac7dd967521f5a, 0x0000004b03a87eb7),
    (26, 256, 0x3a42dfda4eb880f7, 0x000000522c719bba),
    (27, 256, 0xd200d2fc6b54bf60, 0x0000005760b4fdf5),
    (28, 256, 0xc52605bbd486c546, 0x0000005e00d8f74c),
    (29, 256, 0xc761779e63cd762f, 0x00000067be3cd85c),
    (30, 256, 0xca577b1e07f85ca5, 0x0000006f5517f3e4),
    (31, 256, 0xfd50a593c518b3d4, 0x0000007370e7778f),
    (32, 512, 0xc6c87ba5b042650b, 0x000000f7eb08a156),
    (33, 512, 0xc3880d0c9d458304, 0x0000010734b5d160),
    (34, 512, 0xe920927e4d8b2c97, 0x00000118c1edbce0),
    (35, 512, 0x8da7fcda87bde316, 0x0000012a3e9f9110),
    (36, 512, 0xcf09937491514a29, 0x0000013bd6a24bef),
    (37, 512, 0x9b5abbf345cbd7cc, 0x0000014b9d90fac3),
    (38, 512, 0x506312a44668d6a9, 0x0000015e1b5f6148),
    (39, 512, 0x71659ede62b4755f, 0x00000173ef029bcd),
    (40, 512, 0xa7fde73fb74cf2d7, 0x000001866fb72748),
    (41, 512, 0x19e8b461a1dea1d3, 0x000001a046f76b23),
    (42, 512, 0x031c9b868cc3e976, 0x000001afa64c49d3),
    (43, 512, 0xbaa5125faa781854, 0x000001c76789e278),
    (44, 512, 0x4ed55052550d721b, 0x000001d800ccd8eb),
    (45, 512, 0x0fd63ddbdff90677, 0x000001f08ad59ed2),
    (46, 512, 0x36d66546de7fdd6f, 0x000002016f09574b),
    (47, 512, 0x99f997e7eafb69d7, 0x0000021e42e47cb6),
    (48, 512, 0xbecd9c2571312c5d, 0x000002320fe2872b),
    (49, 512, 0xd97371329e488a32, 0x0000024cd73f2ca7),
    (50, 512, 0x30e9b136670749ee, 0x000002681c83b0e0),
    (51, 512, 0x11ad6bc8f47aaeb4, 0x0000027e9261b5d5),
    (52, 512, 0x68e445300af432c1, 0x0000029aa0eb7dbf),
    (53, 512, 0x910fb561657ea98c, 0x000002b3dca04853),
    (54, 512, 0xd619693d8ce5e7a5, 0x000002cc280e9c97),
    (55, 512, 0x24e281f564dbb60a, 0x000002e9fa842713),
    (56, 512, 0x947a7d3bdaab44c5, 0x000003046680f72e),
    (57, 512, 0x2d44fec9c093e0de, 0x00000324198ba810),
    (58, 512, 0x87743c272d29bb4c, 0x0000033ec48c9ac9),
    (59, 512, 0x96aa3b6f67f5d923, 0x0000034faead902c),
    (60, 512, 0x94a4f1faf520b0d3, 0x0000037d713ab005),
    (61, 512, 0xb13ed3a272f711a2, 0x00000397368f3cbd),
    (62, 512, 0x3b1b11805fa4a64a, 0x000003b8a5e2840c),
    (63, 512, 0x4c74caad9172ba71, 0x000003d4be280290),
    (64, 512, 0x035ff643923dd29e, 0x000003fad6c355e1),
    (65, 512, 0x768e9171b11abd3c, 0x0000040eb07fed20),
    (66, 512, 0x75880e6f78a13ddd, 0x000004433d6acf14),
    (67, 512, 0x910b9714f698a877, 0x00000451ea65d5db),
    (68, 512, 0x87f5db6f9fdcf5c7, 0x000004732169e3f7),
    (69, 512, 0x836d4968fbaa3706, 0x000004954068a380),
    (70, 512, 0xc567d73a036421ab, 0x000004bd7cb7bd3d),
    (71, 512, 0x619df40f240b8fed, 0x000004e376c2e972),
    (72, 512, 0x42763a680d5bed8e, 0x000005084275c680),
    (73, 512, 0x5866f064b3230431, 0x0000052906f2c9ab),
    (74, 512, 0x9fa08548b1621a44, 0x0000054708019247),
    (75, 512, 0xb6053078ce0fc303, 0x00000572cc5c72b0),
    (76, 512, 0x4a7aad7bf3890923, 0x0000058e987bc8e9),
    (77, 512, 0xe165613fd75b5a53, 0x000005c20473a211),
    (78, 512, 0x3ff154ac878163a6, 0x000005d659194bf3),
    (79, 512, 0x24b93ade0aa8a532, 0x0000060a201c4f8e),
    (80, 512, 0xc18e2d14cd9bb554, 0x0000062c55cfe48c),
    (81, 512, 0x98cc78302feb58b6, 0x0000066656a07194),
    (82, 512, 0xc6c5fd5a2abc0543, 0x0000067cff94fbf8),
    (83, 512, 0xa7962f514acbba21, 0x000006ab7b5afa2e),
    (84, 512, 0xba02545069ddc6dc, 0x000006d19861364f),
    (85, 512, 0x447c73192c35073e, 0x000006fce315ce35),
    (86, 512, 0x48beef9e2d42b0c2, 0x00000720a8e38b6b),
    (87, 512, 0x4874cf98541a35e0, 0x00000758382a2273),
    (88, 512, 0xad4cf8333a31127a, 0x00000781e1651b1b),
    (89, 512, 0x47ae4859d57888c1, 0x000007b27edbe5bc),
    (90, 512, 0x06f7723cfe5d1891, 0x000007dc2a96d8eb),
    (91, 512, 0xd4e44218d660576d, 0x0000080ac46f02d5),
    (92, 512, 0x7066702b0d5be1f2, 0x00000832c96d154e),
    (93, 512, 0x011209b4f9e11fb9, 0x0000085eefda104c),
    (94, 512, 0x47ffba30a0b35708, 0x00000899badc32dc),
    (95, 512, 0x1a95a6ac4538aaa8, 0x000008b6b69a42b2),
    (96, 512, 0xbda2b239bb2008eb, 0x000008f22d2de38a),
    (97, 512, 0x7ffa0bea90355c6c, 0x0000092e5b23b816),
    (98, 512, 0x1d56ba34be426795, 0x0000094f482e5d1b),
    (99, 512, 0x0aa89d45c502e93d, 0x00000977d94a98ce),
    (100, 512, 0x54369449f6857774, 0x000009c06c9b34cc),
    (101, 512, 0xf7d4dd8445b46765, 0x000009e5dc542259),
    (102, 512, 0xfa8866312f169469, 0x00000a16b54eae93),
    (103, 512, 0xd8a5aea08aef3ff9, 0x00000a381d2cbfe7),
    (104, 512, 0x66bcd2c3d5f9ef0e, 0x00000a8191817be7),
    (105, 512, 0x3fb13a47a012ec81, 0x00000ab562b9a254),
    (106, 512, 0x43100f01c9e5e3ca, 0x00000aeee84c185f),
    (107, 512, 0xca09c50ccee2d054, 0x00000b1c359c047d),
    (108, 512, 0xd7176732ac503f9b, 0x00000b578bc52a73),
    (109, 512, 0xed206e51f8d9422d, 0x00000b8083e0d960),
    (110, 512, 0x17ead5dc6ba0dcd6, 0x00000bcfb1a32ca8),
    (111, 512, 0x5f1dc21e38a969eb, 0x00000c0171becdd6),
    (112, 512, 0xddaa973de33ec528, 0x00000c3edaba4b95),
    (113, 512, 0x2a5eccd7735a3630, 0x00000c630664e7df),
    (114, 512, 0xafcccee5c0b71446, 0x00000cb65392f6e4),
    (115, 512, 0x8fa30c5e7b147e27, 0x00000cd4db391e55),
    (116, 512, 0x5afe0711fdfafd82, 0x00000d08cb4ec35d),
    (117, 512, 0x533a6090238afd4c, 0x00000d336f115d1b),
    (118, 512, 0x90cf11b595e39a84, 0x00000d8e041c2048),
    (119, 512, 0x0d61a3b809444009, 0x00000dcb798afe35),
    (120, 512, 0x7f34da0f54b0d114, 0x00000df3922664e1),
    (121, 512, 0xa52258d5b72f6551, 0x00000e4d37a9872d),
    (122, 512, 0xc1de54d7672878db, 0x00000e6583a94cf6),
    (123, 512, 0x1d03354316a414ab, 0x00000ebffc50308d),
    (124, 512, 0xcebdcc377665412c, 0x00000edee1997cea),
    (125, 512, 0x4ddd4c04b1a12344, 0x00000f21d64b373f),
    (126, 512, 0x64fc8f94e3973658, 0x00000f8f87a8896b),
    (127, 512, 0x68765f78034a334e, 0x00000fb8fe62197e),
    (128, 512, 0xaf36b871a303e816, 0x00000fec6f3afb1e),
    (129, 512, 0x2a4cbf73866c3a28, 0x00001027febfe4e5),
    (130, 512, 0x9cb128aacdcd3b2f, 0x0000106aa8ac569d),
    (131, 512, 0x5511d41c55869124, 0x000010bbd755ddf1),
    (132, 512, 0x42f92461937f284a, 0x000010fb8bceb3b5),
    (133, 512, 0xe2d89a1cf6f1f287, 0x0000114cf5331e34),
    (134, 512, 0xdc631a038956200e, 0x0000116428d2adc5),
    (135, 512, 0xb2e5ac222cd236be, 0x000011ca88e4d4d2),
    (136, 512, 0xbc7d8236655d88e7, 0x000011e39cb94e66),
    (137, 512, 0x073e02d88d2d8e75, 0x0000123136c7933c),
    (138, 512, 0x3ddb9c3873166be0, 0x00001280e4ec6d52),
    (139, 512, 0x7d3b1a845420e1b5, 0x000012c2e7cd6a44),
    (140, 512, 0x60102308aa7b2a6c, 0x000012fc490e6c7d),
    (141, 512, 0xdb22bb2f9eb894aa, 0x00001343f5a85a1a),
    (142, 512, 0xd853f879a13b1606, 0x000013bb7d5f9048),
    (143, 512, 0x001620a03f804b1d, 0x000013e74cc794fd),
    (144, 512, 0xfdb52dda76fbf667, 0x00001442d2f22480),
    (145, 512, 0xa9160110f66e24ff, 0x0000144b899f9dbb),
    (146, 512, 0x77306a30379ae03b, 0x000014cb98eb1f81),
    (147, 512, 0x14f5985d2752319d, 0x000014feab821fc9),
    (148, 512, 0xa4b8ff11de7863f8, 0x0000154a0e60b9c9),
    (149, 512, 0x44b345426455c1b3, 0x000015999c3c569c),
    (150, 512, 0x272677826049b46c, 0x000015c9697f4b92),
    (151, 512, 0x2f9216e2cd74fe40, 0x0000162b1f7bbd39),
    (152, 512, 0x706ae3e763ad8771, 0x00001661371c55e1),
    (153, 512, 0xf7fd345307c2480e, 0x000016e251f28b6a),
    (154, 512, 0x6e94e3d26b3139eb, 0x000016f2429bb8c6),
    (155, 512, 0x5458bbfbb781fcba, 0x0000173efdeca1b9),
    (156, 512, 0xa80e2afeccd93b33, 0x000017bfdcb78adc),
    (157, 512, 0x1e4ccbb22796cf9d, 0x00001826fdcc39c9),
    (158, 512, 0x8fba4b676aaa3663, 0x00001841a1379480),
    (159, 512, 0xf82b843814b315fa, 0x000018886e19b8a3),
    (160, 512, 0x7f21e920ecf753a3, 0x0000191812ca0ea7),
    (161, 512, 0x48bb8ea2c4caa620, 0x0000192f310faccf),
    (162, 512, 0x5cdb652b4952c91b, 0x0000199e1d7437c7),
    (163, 512, 0x6ac1ba6f78c06cd4, 0x000019cd11f82c70),
    (164, 512, 0x9faf5f9ca2669a56, 0x00001a18d5431f6a),
    (165, 512, 0xaa57e9383eb01194, 0x00001a9e7d253d85),
    (166, 512, 0x896967bf495c34d2, 0x00001afb8319b9fc),
    (167, 512, 0xdfad5f05de225f1b, 0x00001b3a59c3093b),
    (168, 512, 0xfd299a99f9f2abdd, 0x00001bb6f1a10799),
    (169, 512, 0xdda239e798fe9fd4, 0x00001bfae0c9692d),
    (170, 512, 0x5fca670414a32c3e, 0x00001c22129dbcff),
    (171, 512, 0x1bb8934314b087de, 0x00001c955db36cd0),
    (172, 512, 0xd96394b4b082200d, 0x00001cfc8619b7e6),
    (173, 512, 0xb612a7735b1c8cbc, 0x00001d303acdd585),
    (174, 512, 0x28e7430fe5875fe1, 0x00001d7ed5b3697d),
    (175, 512, 0x5038e89efdd981b9, 0x00001dc40ec35c59),
    (176, 512, 0x075fd78f1d14db7c, 0x00001e31c83b4a2b),
    (177, 512, 0xc50fafdb5021be15, 0x00001e7cdac82fbc),
    (178, 512, 0xe6dc7572ce7b91c7, 0x00001edd8bb454fc),
    (179, 512, 0x21f7843e7beda537, 0x00001f3a8e019d6c),
    (180, 512, 0xc83385e20b43ec82, 0x00001f70735ec137),
    (181, 512, 0xca818217dddb21fd, 0x0000201ca44c5a3c),
    (182, 512, 0xe6035defea48f933, 0x00002038e3346658),
    (183, 512, 0x47262a4f953dac5a, 0x000020c2e554314e),
    (184, 512, 0xe24c7246260873ea, 0x000021197e618d64),
    (185, 512, 0xeef6b57c9b58e9e1, 0x0000217ea48ecddc),
    (186, 512, 0x2becd3346e386142, 0x000021c496d4a5f9),
    (187, 512, 0x63c6207bdf3b40a3, 0x0000220e0f2eec0c),
    (188, 512, 0x3056ce8989767d4b, 0x0000228eb76cd137),
    (189, 512, 0x91af61c307cee780, 0x000022e17e2ea501),
    (190, 512, 0xda359da225f6d54f, 0x00002358a2debc19),
    (191, 512, 0x0a5f7a2a55607ba0, 0x0000238a79dac18c),
    (192, 512, 0x27bb75bf5224638a, 0x00002403a58e2351),
    (193, 512, 0x1ebfdb94630f5d0f, 0x00002492a10cb339),
    (194, 512, 0x6eae5e51d9c5f6fb, 0x000024ce4bf98715),
    (195, 512, 0x08d903b4daedc2e0, 0x0000250d1e15886c),
    (196, 512, 0xc722a2f7fa7cd686, 0x0000258a99ed0c9e),
    (197, 512, 0x8f71faf0e54e361d, 0x000025dee11976f5),
    (198, 512, 0x87f64695c91a54e7, 0x0000264e00a43da0),
    (199, 512, 0xc719cbac2c336b92, 0x000026d327277ac1),
    (200, 512, 0xe7e647afaf771ade, 0x000027523a5c44bf),
    (201, 512, 0x12d4b5c38ce8c946, 0x0000273898432545),
    (202, 512, 0xf2e0cd4067bdc94a, 0x000027e47bb2c935),
    (203, 512, 0x21b79f14d6d947d3, 0x0000281e64977f0d),
    (204, 512, 0x515093f952f18cd6, 0x0000289691a473fd),
    (205, 512, 0xd47b160a1b1022c8, 0x00002903e8b52411),
    (206, 512, 0xc02fc96684715a16, 0x0000297515608601),
    (207, 512, 0xef51e68efba72ed0, 0x000029ef73604804),
    (208, 512, 0x9e3be6e5448b4f33, 0x00002a2846ed074b),
    (209, 512, 0x81d446c6d5fec063, 0x00002a92ca693455),
    (210, 512, 0xff215de8224e57d5, 0x00002b2271fe3729),
    (211, 512, 0xe2524d9ba8f69796, 0x00002b64b99c3ba2),
    (212, 512, 0xf6b28e26097b7e4b, 0x00002bd768b6e068),
    (213, 512, 0x893a487f30ce1644, 0x00002c67f722b4b2),
    (214, 512, 0x386566c3fc9871df, 0x00002cc1cf8b4037),
    (215, 512, 0x1e0ed78edf1f558a, 0x00002d3948d36c7f),
    (216, 512, 0xe3bc20c31e61f113, 0x00002d6d6b12e025),
    (217, 512, 0xd6c3ad2e23021882, 0x00002deff7572241),
    (218, 512, 0xb4a9f95cf0f69c5a, 0x00002e67d537aa36),
    (219, 512, 0x6e98ed6f6c38e82f, 0x00002e9720626789),
    (220, 512, 0x2e01edba33fddac7, 0x00002f407c6b0198),
    (221, 512, 0x559d02e1f5f57ccc, 0x00002fb6a5ab4f24),
    (222, 512, 0xac18f5a916adcd8e, 0x0000304ae1c5c57e),
    (223, 512, 0x15789fbaddb86f4b, 0x0000306f6e019c78),
    (224, 512, 0xf4a9c36d5bc4c408, 0x000030da40434213),
    (225, 512, 0xf640f90fd2727f44, 0x00003189ed37b90c),
    (226, 512, 0xb5313d390d61884a, 0x000031e152616b37),
    (227, 512, 0x4bae6b3ce9160939, 0x0000321f40aeac42),
    (228, 512, 0x838c34480f1a66a1, 0x000032f389c0f78e),
    (229, 512, 0xb1c4a52c8e3d6060, 0x0000330062a40284),
    (230, 512, 0xe0f1110c6d0ed822, 0x0000338be435644f),
    (231, 512, 0x9f1a8ccdcea68d4b, 0x000034045a4e97e1),
    (232, 512, 0x3261ed62223f3099, 0x000034702cfc401c),
    (233, 512, 0xf2191e2311022d65, 0x00003509dd19c9fc),
    (234, 512, 0xf102a395c2033abc, 0x000035654dc96fae),
    (235, 512, 0x11fe378f027906b6, 0x000035b5193b0264),
    (236, 512, 0xf777f2c026b337aa, 0x000036704f5d9297),
    (237, 512, 0x1b04e9c2ee143f32, 0x000036dfbb7af218),
    (238, 512, 0x2fcec95266f9352c, 0x00003785c8df24a9),
    (239, 512, 0xfe2b0e47e427dd85, 0x000037cbdf5da729),
    (240, 512, 0x72b49bf2225f6c6d, 0x0000382227c15855),
    (241, 512, 0x50486b43df7df9c7, 0x0000389b88be6453),
    (242, 512, 0x5192a3e53181c8ab, 0x000038ddf3d67263),
    (243, 512, 0xe9f5d8365296fd5e, 0x0000399f1c6c9e9c),
    (244, 512, 0xc740263f0301efa8, 0x00003a147146512d),
    (245, 512, 0x23cd0f2b5671e67d, 0x00003ab10bcc0d9d),
    (246, 512, 0x002ccc7e5cd41390, 0x00003ad6cd14a6c0),
    (247, 512, 0x9aafb3c02544b31b, 0x00003b8cb8779fb0),
    (248, 512, 0x72ba07a78b121999, 0x00003c24142a5a3f),
    (249, 512, 0x3d784aa58edfc7b4, 0x00003cd084817d99),
    (250, 512, 0xaab750424d8004af, 0x00003d506a8e098e),
    (251, 512, 0x84403fcf8e6b5ca2, 0x00003d4c54c2aec4),
    (252, 512, 0x71eb7455ec98e207, 0x00003e655715cf2c),
    (253, 512, 0xd752b4f19301595b, 0x00003ecd7b2ca5ac),
    (254, 512, 0xc4674129750499de, 0x00003e99e86d3e95),
    (255, 512, 0x9772baff5cd12ef5, 0x00003f895c019841),
];

// ---- dRAID ----------------------------------------------------------------------

fn draid_rand(s: &mut [u64; 2]) -> u64 {
    let s0 = s[0];
    let mut s1 = s[1];
    let result = s0.wrapping_add(s1).rotate_left(17).wrapping_add(s0);
    s1 ^= s0;
    s[0] = s0.rotate_left(49) ^ s1 ^ (s1 << 21);
    s[1] = s1.rotate_left(28);
    result
}

/// The geometry of a dRAID vdev (`vdev_draid_config_t`).
#[derive(Clone, Debug)]
pub struct DraidCfg {
    pub ndata: u64,
    pub nparity: u64,
    pub nspares: u64,
    /// Children per slice (the width unless failure domains are used).
    pub children: u64,
    pub ngroups: u64,
    /// Number of children of the vdev (a multiple of `children`).
    pub width: u64,
    perms: Vec<u8>,
    nperms: u64,
    pub groupwidth: u64,
    pub ndisks: u64,
    pub groupsz: u64,
    pub devslicesz: u64,
}

/// The base permutation table of `children` columns: every row a Fisher-Yates
/// shuffle of the previous one, from the fixed seed of the map; checked
/// against the map's checksum like `vdev_draid_generate_perms`.
fn generate_perms(children: u64) -> Result<(Vec<u8>, u64)> {
    let Some(&(c, nperms, seed, checksum)) = children
        .checked_sub(2)
        .and_then(|i| DRAID_MAPS.get(i as usize))
    else {
        return Err(unsupported("a dRAID vdev with this many children"));
    };
    if c as u64 != children {
        return Err(corrupt("dRAID map table out of order"));
    }
    let n = children as usize;
    let mut perms = vec![0u8; n * nperms as usize];
    let mut prev: Vec<u8> = (0..n).map(|i| i as u8).collect();
    let mut rng = [DRAID_SEED, seed];
    for i in 0..nperms as usize {
        let mut row = prev.clone();
        for j in (1..n).rev() {
            let k = (draid_rand(&mut rng) % (j as u64 + 1)) as usize;
            row.swap(j, k);
        }
        perms[i * n..(i + 1) * n].copy_from_slice(&row);
        prev = row;
    }
    // Each row must be a permutation, and the table must match its checksum.
    for i in 0..nperms as usize {
        let mut seen = vec![false; n];
        for &v in &perms[i * n..(i + 1) * n] {
            if v as usize >= n || std::mem::replace(&mut seen[v as usize], true) {
                return Err(corrupt("a dRAID permutation map does not verify"));
            }
        }
    }
    if hash::fletcher4(&perms, false)[0] != checksum {
        return Err(corrupt("a dRAID permutation map does not match its checksum"));
    }
    Ok((perms, nperms as u64))
}

/// `vdev_draid_shuffle_perms`: mixes the i-th disk of every slice of a big
/// width row (failure domains).
fn shuffle_perms(perms: &mut [u8], children: u64, nperms_all: u64, width: u64) {
    let cn = children as usize;
    let n = (width / children) as usize;
    let nperms = (nperms_all as usize / n) * n;
    if width <= children {
        return;
    }
    let seed = DRAID_MAPS[cn - 2].2;
    let mut rng = [DRAID_SEED, seed];
    let mut cmap = vec![0usize; n];
    let mut i = 0;
    while i < nperms {
        for j in 0..cn {
            for k in (1..n).rev() {
                for l in 0..cn {
                    if perms[(i + k) * cn + l] == perms[i * cn + j] {
                        cmap[k] = l;
                    }
                }
            }
            cmap[0] = j;
            for k in (1..n).rev() {
                perms[(i + k) * cn + cmap[k]] =
                    perms[(i + k) * cn + cmap[k]].wrapping_add((k * cn) as u8);
            }
            for k in (1..n).rev() {
                let l = (draid_rand(&mut rng) % (k as u64 + 1)) as usize;
                if k == l {
                    continue;
                }
                perms.swap((i + k) * cn + cmap[k], (i + l) * cn + cmap[l]);
            }
        }
        i += n;
    }
}

impl DraidCfg {
    /// Reads the geometry from the vdev's config (`vdev_draid_init`).
    pub fn from_config(c: &NvList, width: usize) -> Result<DraidCfg> {
        let ndata = c.u64("draid_ndata").ok_or_else(|| corrupt("dRAID without draid_ndata"))?;
        let nparity = c.u64("nparity").unwrap_or(0);
        if nparity == 0 || nparity > 3 {
            return Err(corrupt("a dRAID vdev with an impossible parity"));
        }
        let width = width as u64;
        let children = c.u64("draid_nchildren").unwrap_or(width);
        if width == 0 || children == 0 || children > 255 || width > 255 || width % children != 0 {
            return Err(corrupt("a dRAID vdev with an impossible width"));
        }
        let nspares = c.u64("draid_nspares").unwrap_or(0);
        if nspares > 100 {
            return Err(corrupt("a dRAID vdev with too many spares"));
        }
        let ngroups = c.u64("draid_ngroups").unwrap_or(0);
        if ngroups == 0 || ngroups > 255 {
            return Err(corrupt("a dRAID vdev with an impossible group count"));
        }
        let fgrps = width / children;
        let nspare = nspares.div_ceil(fgrps);
        if ndata == 0 || ndata > 255 || children < ndata + nparity + nspare {
            return Err(corrupt("a dRAID vdev with an impossible group width"));
        }
        let (mut perms, nperms) = generate_perms(children)?;
        if width > children {
            shuffle_perms(&mut perms, children, nperms, width);
        }
        let groupwidth = ndata + nparity;
        if nspares > width {
            return Err(corrupt("a dRAID vdev with more spares than children"));
        }
        let ndisks = width - nspares;
        let groupsz = groupwidth * DRAID_ROWHEIGHT;
        if ndisks == 0 || groupwidth > ndisks || (groupwidth * ngroups) % ndisks != 0 {
            return Err(corrupt("a dRAID vdev with an inconsistent layout"));
        }
        if ngroups / fgrps == 0 {
            return Err(corrupt("a dRAID vdev with fewer groups than failure groups"));
        }
        let devslicesz = groupsz * ngroups / ndisks;
        if devslicesz < DRAID_ROWHEIGHT || devslicesz % DRAID_ROWHEIGHT != 0 {
            return Err(corrupt("a dRAID vdev with an inconsistent slice size"));
        }
        Ok(DraidCfg {
            ndata,
            nparity,
            nspares,
            children,
            ngroups,
            width,
            perms,
            nperms,
            groupwidth,
            ndisks,
            groupsz,
            devslicesz,
        })
    }

    /// `vdev_draid_get_perm`: offset of the base permutation in the table
    /// and the iteration number for permutation index `pindex`.
    fn get_perm(&self, pindex: u64) -> (usize, u64) {
        let n = self.width / self.children;
        let ncols = self.children;
        let nperms = (self.nperms / n) * n;
        let poff = pindex % (nperms * ncols);
        let base = (poff / (ncols * n)) * (ncols * n);
        let iter = (poff % ncols) + (pindex % n) * ncols;
        (base as usize, iter)
    }

    fn permute_id(&self, base: usize, iter: u64, index: u64) -> usize {
        let at = if self.width > self.children {
            let off = (iter / self.children) * self.children;
            base + ((index + iter) % self.children + off) as usize
        } else {
            return ((self.perms.get(base + index as usize).copied().unwrap_or(0) as u64 + iter)
                % self.children) as usize;
        };
        self.perms.get(at).copied().unwrap_or(0) as usize
    }

    /// `vdev_draid_psize_to_asize`: every row of data takes a full group.
    pub fn psize_to_asize(&self, psize: u64, ashift: u32) -> u64 {
        let rows = (psize.max(1) - 1) / (self.ndata << ashift) + 1;
        (rows * self.groupwidth) << ashift
    }

    fn asize_to_psize(&self, asize: u64) -> u64 {
        (asize / self.groupwidth) * self.ndata
    }

    /// The child that holds `physical_offset` of distributed spare
    /// `spare_id` (`vdev_draid_spare_get_child`).
    pub fn spare_child(&self, spare_id: u64, physical_offset: u64) -> usize {
        let fgrps = self.width / self.children;
        let mut perm = (physical_offset / self.devslicesz) * fgrps;
        perm += spare_id % fgrps;
        let (base, iter) = self.get_perm(perm);
        let idx = (self.children - 1).saturating_sub(spare_id / fgrps);
        self.permute_id(base, iter, idx)
    }

    /// `vdev_draid_logical_to_physical`: (physical offset on the first
    /// disk of the group, permutation, start in it, disks in the slice).
    fn logical_to_physical(&self, ashift: u32, logical: u64) -> Result<(u64, u64, u64, u64)> {
        let bad = || corrupt("a dRAID offset outside the layout");
        let b_offset = logical >> ashift;
        let rowheight_sectors = DRAID_ROWHEIGHT >> ashift;
        let groupwidth = self.groupwidth;
        let ngroups = self.ngroups;
        let mut group = logical / self.groupsz;
        let fgrps = self.width / self.children;
        let mut perm = (group / ngroups) * fgrps;
        let biggies = self.nspares % fgrps;
        group %= ngroups;
        let ngroups1 = ngroups / fgrps;
        let poff = if biggies == 0 || group < biggies * ngroups1 {
            group / ngroups1
        } else {
            biggies + (group - biggies * ngroups1) / (ngroups1 + 1)
        };
        if poff >= fgrps {
            return Err(bad());
        }
        perm += poff;
        let ndisks = self.ndisks / fgrps + u64::from(biggies != 0 && poff >= biggies);
        if ndisks == 0 {
            return Err(bad());
        }
        let b_offset = b_offset % (rowheight_sectors * groupwidth);
        let perm_rows = (groupwidth * ngroups) / self.ndisks;
        group = if biggies == 0 || poff <= biggies {
            group.checked_sub(poff * ngroups1).ok_or_else(bad)?
        } else {
            group
                .checked_sub(biggies * ngroups1 + (poff - biggies) * (ngroups1 + 1))
                .ok_or_else(bad)?
        };
        let groupstart = (group * groupwidth) % ndisks;
        let ngroups_eff = ngroups1 + u64::from(biggies != 0 && poff >= biggies);
        let row = (perm / fgrps) * perm_rows + ((group % ngroups_eff) * groupwidth) / ndisks;
        Ok((
            ((rowheight_sectors * row) + b_offset / groupwidth) << ashift,
            perm,
            groupstart,
            ndisks,
        ))
    }

    /// One row of the block at `io_offset` (`vdev_draid_map_alloc_row`):
    /// the row and how many bytes of `abd_size` it holds.
    fn row(&self, ashift: u32, io_offset: u64, abd_offset: usize, abd_size: u64) -> Result<(Row, u64)> {
        let mut io_size = abd_size;
        let io_asize = self.psize_to_asize(io_size, ashift);
        let group = io_offset / self.groupsz;
        let start_offset = (group + 1) * self.groupsz;
        if io_offset + io_asize > start_offset {
            io_size = self.asize_to_psize(start_offset - io_offset);
        }
        let (mut physical, perm, groupstart, ndisks) = self.logical_to_physical(ashift, io_offset)?;
        let groupwidth = self.groupwidth;
        let mut wrap = groupwidth;
        if groupstart + groupwidth > ndisks {
            wrap = ndisks - groupstart;
        }
        let psize = io_size >> ashift;
        let q = psize / self.ndata;
        let r = psize - q * self.ndata;
        let bc = if r == 0 { 0 } else { r + self.nparity };
        if bc >= groupwidth {
            return Err(corrupt("a dRAID block that does not fit its group"));
        }
        let (base, iter) = self.get_perm(perm);
        let mut cols = Vec::with_capacity(groupwidth as usize);
        let mut at = abd_offset;
        for i in 0..groupwidth {
            let c = (groupstart + i) % ndisks;
            if i == wrap {
                physical += DRAID_ROWHEIGHT;
            }
            let size = (if q == 0 && i >= bc {
                0
            } else if i < bc {
                (q + 1) << ashift
            } else {
                q << ashift
            }) as usize;
            let is_data = i >= self.nparity;
            cols.push(Col {
                dev: self.permute_id(base, iter, c),
                off: physical,
                size,
                at: if is_data { at } else { 0 },
                scratch: false,
            });
            if is_data {
                at += size;
            }
        }
        let psz = cols[0].size;
        Ok((
            Row {
                nparity: self.nparity as usize,
                psz,
                cols,
            },
            io_size,
        ))
    }

    /// The rows of a block of `size` bytes (a whole number of sectors) at
    /// vdev offset `offset`: one, or two when it spans a group boundary.
    pub fn rows(&self, ashift: u32, offset: u64, size: u64) -> Result<Vec<Row>> {
        if size == 0 || size > (16 << 20) || offset % (self.groupwidth << ashift) != 0 {
            return Err(corrupt("a dRAID block with an impossible position"));
        }
        let (r0, s0) = self.row(ashift, offset, 0, size)?;
        let mut out = vec![r0];
        if s0 < size {
            let off2 = offset + self.psize_to_asize(s0, ashift);
            let (r1, s1) = self.row(ashift, off2, s0 as usize, size - s0)?;
            if s1 != size - s0 {
                return Err(corrupt("a dRAID block that spans three groups"));
            }
            out.push(r1);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_basics() {
        assert_eq!(gf_mul(2, 0x80), 0x1d);
        assert_eq!(gf_mul(1, 77), 77);
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1);
        }
    }

    #[test]
    fn parity_rebuilds_two_lost_columns() {
        let a: Vec<u8> = (0..16).map(|i| i * 7 + 1).collect();
        let b: Vec<u8> = (0..16).map(|i| i * 13 + 5).collect();
        let c: Vec<u8> = (0..16).map(|i| 255 - i * 3).collect();
        let p = parity(3, 16, &[&a, &b, &c]);
        let row = Row {
            nparity: 3,
            psz: 16,
            cols: (0..6)
                .map(|i| Col {
                    dev: i,
                    off: 0,
                    size: 16,
                    at: if i >= 3 { (i - 3) * 16 } else { 0 },
                    scratch: false,
                })
                .collect(),
        };
        let mut buf = [a.clone(), b.clone(), c.clone()].concat();
        buf[..16].fill(0);
        buf[32..48].fill(0);
        let par: Vec<Option<Vec<u8>>> = p.into_iter().map(Some).collect();
        assert!(solve_row(&row, &[0, 2], &par, &mut buf));
        assert_eq!(&buf[..16], &a[..]);
        assert_eq!(&buf[32..], &c[..]);
    }

    #[test]
    fn draid_maps_verify() {
        // Every map must be a valid permutation table with its checksum.
        for children in [2u64, 5, 14, 33, 255] {
            let (p, n) = generate_perms(children).expect("map");
            assert_eq!(p.len() as u64, children * n);
        }
    }

    #[test]
    fn expand_widths() {
        let e = Expand {
            txgs: vec![10, 20],
            expanding: false,
        };
        assert_eq!(e.width_at(6, 5), 4);
        assert_eq!(e.width_at(6, 10), 5);
        assert_eq!(e.width_at(6, 19), 5);
        assert_eq!(e.width_at(6, 20), 6);
        assert_eq!(e.original_width(6), 4);
    }
}
