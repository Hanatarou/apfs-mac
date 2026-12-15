//! ext2/3/4 superblock decoding and feature support policies.
//! Bit values follow e2fsprogs ext2_fs.h / kernel fs/ext4/ext4.h.

use crate::fs_core::{FsError, Result};

use crate::fs_ext4::util::{crc32c_raw, le16, le32, put32, uuid_str};

pub const MAGIC: u16 = 0xEF53;

// feature compat
pub const COMPAT_ORPHAN_FILE: u32 = 0x1000;

// feature incompat
pub const INCOMPAT_FILETYPE: u32 = 0x0002;
pub const INCOMPAT_RECOVER: u32 = 0x0004;
pub const INCOMPAT_JOURNAL_DEV: u32 = 0x0008;
pub const INCOMPAT_META_BG: u32 = 0x0010;
pub const INCOMPAT_EXTENTS: u32 = 0x0040;
pub const INCOMPAT_64BIT: u32 = 0x0080;
pub const INCOMPAT_MMP: u32 = 0x0100;
pub const INCOMPAT_FLEX_BG: u32 = 0x0200;
pub const INCOMPAT_EA_INODE: u32 = 0x0400;
pub const INCOMPAT_DIRDATA: u32 = 0x1000;
pub const INCOMPAT_CSUM_SEED: u32 = 0x2000;
pub const INCOMPAT_LARGEDIR: u32 = 0x4000;
pub const INCOMPAT_INLINE_DATA: u32 = 0x8000;
pub const INCOMPAT_ENCRYPT: u32 = 0x10000;
pub const INCOMPAT_CASEFOLD: u32 = 0x20000;

// feature ro_compat
pub const RO_SPARSE_SUPER: u32 = 0x0001;
pub const RO_LARGE_FILE: u32 = 0x0002;
pub const RO_HUGE_FILE: u32 = 0x0008;
pub const RO_SPARSE_SUPER2: u32 = 0x0800;
pub const RO_GDT_CSUM: u32 = 0x0010;
pub const RO_DIR_NLINK: u32 = 0x0020;
pub const RO_EXTRA_ISIZE: u32 = 0x0040;
pub const RO_HAS_SNAPSHOT: u32 = 0x0080;
pub const RO_QUOTA: u32 = 0x0100;
pub const RO_BIGALLOC: u32 = 0x0200;
pub const RO_METADATA_CSUM: u32 = 0x0400;
pub const RO_PROJECT: u32 = 0x2000;
pub const RO_VERITY: u32 = 0x8000;
/// ext4 readonly marker (set by `tune2fs -O readonly`): the volume is meant
/// to be mounted read-only; reading it is always safe.
pub const RO_READONLY: u32 = 0x1000;
/// Orphan file (e2fsprogs 1.47+ default with metadata_csum): deleted-but-open
/// inodes live in a dedicated file instead of the journal. On a cleanly
/// unmounted volume its entries are empty, so reading AND writing the rest of
/// the filesystem without touching it is what the kernel itself does.
pub const RO_ORPHAN_FILE: u32 = 0x1_0000;

// group flags (bg_flags)
pub const BG_INODE_UNINIT: u16 = 0x0001;
pub const BG_BLOCK_UNINIT: u16 = 0x0002;
pub const BG_INODE_ZEROED: u16 = 0x0004;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeatureFlags {
    pub compat: u32,
    pub incompat: u32,
    pub ro_compat: u32,
}

#[derive(Debug, Clone)]
pub struct SuperBlock {
    /// Complete raw bytes (1024) — the base for the write patches.
    pub raw: Vec<u8>,
    pub inodes_count: u64,
    pub blocks_count: u64,
    pub free_blocks: u64,
    pub free_inodes: u64,
    pub first_data_block: u32,
    pub log_block_size: u32,
    pub blocks_per_group: u64,
    pub inodes_per_group: u64,
    pub inode_size: u16,
    pub rev_level: u32,
    pub state: u16,
    pub first_ino: u32,
    pub desc_size: u16,
    pub features: FeatureFlags,
    pub uuid: [u8; 16],
    pub label: String,
    pub journal_inum: u32,
    pub has_journal: bool,
    pub checksum_seed: u32,
}

impl SuperBlock {
    pub fn parse(buf: &[u8]) -> Result<SuperBlock> {
        if buf.len() < 1024 {
            return Err(FsError::BadImage(
                "source too short to contain a superblock".into(),
            ));
        }
        let magic = le16(buf, 0x38);
        if magic != MAGIC {
            return Err(FsError::BadImage(format!(
                "ext2/3/4 magic (0xEF53) missing — found 0x{:04X}",
                magic
            )));
        }
        let log_block_size = le32(buf, 0x18);
        if log_block_size > 6 {
            return Err(FsError::Corrupt(format!(
                "invalid block size (log {})",
                log_block_size
            )));
        }
        let inode_size = le16(buf, 0x58);
        if inode_size < 128 || inode_size > 1024 || inode_size % 4 != 0 {
            return Err(FsError::Corrupt(format!(
                "invalid inode size ({})",
                inode_size
            )));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&buf[0x68..0x78]);
        let label_end = buf[0x78..0x88].iter().position(|&c| c == 0).unwrap_or(16);
        let label = String::from_utf8_lossy(&buf[0x78..0x78 + label_end]).into_owned();
        let compat = le32(buf, 0x5C);
        let incompat = le32(buf, 0x60);
        let ro_compat = le32(buf, 0x64);

        Ok(SuperBlock {
            raw: buf[..1024].to_vec(),
            inodes_count: le32(buf, 0x00) as u64,
            blocks_count: le32(buf, 0x04) as u64 | ((le32(buf, 0x150) as u64) << 32),
            free_blocks: le32(buf, 0x0C) as u64 | ((le32(buf, 0x158) as u64) << 32),
            free_inodes: le32(buf, 0x10) as u64,
            first_data_block: le32(buf, 0x14),
            log_block_size,
            blocks_per_group: le32(buf, 0x20) as u64,
            inodes_per_group: le32(buf, 0x28) as u64,
            inode_size,
            rev_level: le32(buf, 0x4C),
            state: le16(buf, 0x3A),
            first_ino: le32(buf, 0x54),
            desc_size: le16(buf, 0xFE),
            features: FeatureFlags {
                compat,
                incompat,
                ro_compat,
            },
            uuid,
            label,
            journal_inum: le32(buf, 0xE0),
            has_journal: compat & 0x4 != 0,
            checksum_seed: le32(buf, 0x270),
        })
    }

    pub fn patch_free_blocks(&mut self, v: u64) {
        put32(&mut self.raw, 0x0C, v as u32);
        put32(&mut self.raw, 0x158, (v >> 32) as u32);
        self.free_blocks = v;
    }

    pub fn patch_free_inodes(&mut self, v: u64) {
        put32(&mut self.raw, 0x10, v as u32);
        self.free_inodes = v;
    }
}

/// Known feature bit names (for `info`).
pub fn describe_features(f: FeatureFlags) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut unknown = Vec::new();
    // compat
    if f.compat & 0x4 != 0 {
        names.push("has_journal".into());
    }
    if f.compat & 0x10 != 0 {
        names.push("resize_inode".into());
    }
    if f.compat & 0x20 != 0 {
        names.push("dir_index".into());
    }
    if f.compat & COMPAT_ORPHAN_FILE != 0 {
        names.push("orphan_file".into());
    }
    // incompat
    if f.incompat & INCOMPAT_FILETYPE != 0 {
        names.push("filetype".into());
    }
    if f.incompat & INCOMPAT_RECOVER != 0 {
        names.push("needs_recovery".into());
    }
    if f.incompat & INCOMPAT_META_BG != 0 {
        names.push("meta_bg".into());
    }
    if f.incompat & INCOMPAT_EXTENTS != 0 {
        names.push("extents".into());
    }
    if f.incompat & INCOMPAT_64BIT != 0 {
        names.push("64bit".into());
    }
    if f.incompat & INCOMPAT_MMP != 0 {
        names.push("mmp".into());
    }
    if f.incompat & INCOMPAT_FLEX_BG != 0 {
        names.push("flex_bg".into());
    }
    if f.incompat & INCOMPAT_EA_INODE != 0 {
        names.push("ea_inode".into());
    }
    if f.incompat & INCOMPAT_DIRDATA != 0 {
        names.push("dirdata".into());
    }
    if f.incompat & INCOMPAT_CSUM_SEED != 0 {
        names.push("csum_seed".into());
    }
    if f.incompat & INCOMPAT_LARGEDIR != 0 {
        names.push("large_dir".into());
    }
    if f.incompat & INCOMPAT_INLINE_DATA != 0 {
        names.push("inline_data".into());
    }
    if f.incompat & INCOMPAT_ENCRYPT != 0 {
        names.push("encrypt".into());
    }
    if f.incompat & INCOMPAT_CASEFOLD != 0 {
        names.push("casefold".into());
    }
    // ro_compat
    if f.ro_compat & RO_SPARSE_SUPER != 0 {
        names.push("sparse_super".into());
    }
    if f.ro_compat & RO_LARGE_FILE != 0 {
        names.push("large_file".into());
    }
    if f.ro_compat & RO_HUGE_FILE != 0 {
        names.push("huge_file".into());
    }
    if f.ro_compat & RO_SPARSE_SUPER2 != 0 {
        names.push("sparse_super2".into());
    }
    if f.ro_compat & RO_GDT_CSUM != 0 {
        names.push("gdt_csum".into());
    }
    if f.ro_compat & RO_DIR_NLINK != 0 {
        names.push("dir_nlink".into());
    }
    if f.ro_compat & RO_EXTRA_ISIZE != 0 {
        names.push("extra_isize".into());
    }
    if f.ro_compat & RO_HAS_SNAPSHOT != 0 {
        names.push("has_snapshot".into());
    }
    if f.ro_compat & RO_QUOTA != 0 {
        names.push("quota".into());
    }
    if f.ro_compat & RO_BIGALLOC != 0 {
        names.push("bigalloc".into());
    }
    if f.ro_compat & RO_METADATA_CSUM != 0 {
        names.push("metadata_csum".into());
    }
    if f.ro_compat & RO_PROJECT != 0 {
        names.push("project".into());
    }
    if f.ro_compat & RO_VERITY != 0 {
        names.push("verity".into());
    }
    if f.ro_compat & RO_READONLY != 0 {
        names.push("readonly".into());
    }
    if f.ro_compat & RO_ORPHAN_FILE != 0 {
        names.push("orphan_file".into());
    }
    const KNOWN_INCOMPAT: u32 = INCOMPAT_FILETYPE
        | INCOMPAT_RECOVER
        | INCOMPAT_JOURNAL_DEV
        | INCOMPAT_META_BG
        | INCOMPAT_EXTENTS
        | INCOMPAT_64BIT
        | INCOMPAT_MMP
        | INCOMPAT_FLEX_BG
        | INCOMPAT_EA_INODE
        | INCOMPAT_DIRDATA
        | INCOMPAT_CSUM_SEED
        | INCOMPAT_LARGEDIR
        | INCOMPAT_INLINE_DATA
        | INCOMPAT_ENCRYPT
        | INCOMPAT_CASEFOLD;
    const KNOWN_RO: u32 = RO_SPARSE_SUPER
        | RO_LARGE_FILE
        | RO_HUGE_FILE
        | RO_SPARSE_SUPER2
        | RO_GDT_CSUM
        | RO_DIR_NLINK
        | RO_EXTRA_ISIZE
        | RO_HAS_SNAPSHOT
        | RO_QUOTA
        | RO_BIGALLOC
        | RO_METADATA_CSUM
        | RO_PROJECT
        | RO_VERITY
        | RO_READONLY
        | RO_ORPHAN_FILE;
    let unk = f.incompat & !KNOWN_INCOMPAT;
    for b in 0..32 {
        if unk & (1 << b) != 0 {
            unknown.push(format!("incompat 0x{:X}", 1u32 << b));
        }
    }
    let unk_ro = f.ro_compat & !KNOWN_RO;
    for b in 0..32 {
        if unk_ro & (1 << b) != 0 {
            unknown.push(format!("ro_compat 0x{:X}", 1u32 << b));
        }
    }
    (names, unknown)
}

/// Refusal/warning policy. Returns warnings or a support error.
///
/// Semantics follow ext4 itself: an unknown `incompat` bit means the on-disk
/// layout may be uninterpretable, so opening is refused. An unknown
/// `ro_compat` bit is by definition compatible with reading — the kernel
/// mounts such volumes read-only — so a read-only open is allowed with a
/// warning, and only a write open is refused (we cannot know how the
/// feature affects metadata we would modify).
pub fn check_support(f: FeatureFlags, allow_dirty: bool, writable: bool) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    let (_names, unknown) = describe_features(f);
    if !unknown.is_empty() {
        // Unknown incompat bits: refuse outright, the layout may be unreadable.
        let unk_inc: Vec<String> = unknown
            .iter()
            .filter(|u| u.starts_with("incompat"))
            .map(|u| u.to_string())
            .collect();
        if !unk_inc.is_empty() {
            return Err(FsError::Unsupported(format!(
                "unknown feature bits ({}) — refusing for safety",
                unk_inc.join(", ")
            )));
        }
        // Unknown ro_compat bits: safe to read (that is what ro_compat means);
        // refuse only when the caller wants to write.
        if writable {
            let unk_ro: Vec<String> = unknown
                .iter()
                .filter(|u| u.starts_with("ro_compat"))
                .map(|u| u.to_string())
                .collect();
            return Err(FsError::Unsupported(format!(
                "unknown ro_compat bits ({}) — open read-only instead",
                unk_ro.join(", ")
            )));
        }
        warnings.push(format!(
            "unknown ro_compat bits ({}) present: opened read-only at your own risk",
            unknown.join(", ")
        ));
    }
    if f.incompat & INCOMPAT_RECOVER != 0 {
        if !allow_dirty {
            return Err(FsError::Dirty(
                "journal contains pending transactions; unmount cleanly (or run fsck) before use"
                    .into(),
            ));
        }
        warnings.push(
            "journal with pending transactions: reading at your own risk (--allow-dirty)".into(),
        );
    }
    if f.incompat & INCOMPAT_CASEFOLD != 0 {
        warnings.push("casefold present: name lookups are done by exact equality".into());
    }
    // mkfs sets both bits together; one line says it.
    if f.compat & COMPAT_ORPHAN_FILE != 0 || f.ro_compat & RO_ORPHAN_FILE != 0 {
        warnings.push("orphan_file present: its entries are finished before the first write".into());
    }
    if f.ro_compat & RO_HAS_SNAPSHOT != 0 {
        warnings.push("has_snapshot: old snapshots may confuse reading".into());
    }
    if f.ro_compat & RO_QUOTA != 0 {
        warnings.push("quota present: usage is kept, limits are not enforced".into());
    }
    if f.ro_compat & RO_PROJECT != 0 {
        warnings.push("project quotas: usage is kept, limits are not enforced".into());
    }
    if f.ro_compat & RO_VERITY != 0 {
        warnings.push("verity present: files with fs-verity are not verified".into());
    }
    if f.ro_compat & RO_READONLY != 0 {
        warnings.push("readonly marker present: the volume is flagged read-only".into());
    }
    Ok(warnings)
}

/// Block where the group descriptors start: the one after the primary
/// superblock, which is block 1 with 1 KiB blocks even when `bigalloc`
/// makes the first data block 0.
pub fn gdt_start(sb: &SuperBlock) -> u64 {
    let sb_block = u64::from(sb.log_block_size == 0);
    u64::from(sb.first_data_block).max(sb_block) + 1
}

/// Whether group `g` holds a copy of the superblock and descriptors.
pub fn has_super_copy(sb: &SuperBlock, g: u64) -> bool {
    if g == 0 {
        return true;
    }
    if sb.features.compat & 0x200 != 0 {
        // sparse_super2 names its two backup groups.
        return g == u64::from(le32(&sb.raw, 0x24C)) || g == u64::from(le32(&sb.raw, 0x250));
    }
    if sb.features.ro_compat & RO_SPARSE_SUPER == 0 || g == 1 {
        return true;
    }
    [3u64, 5, 7].iter().any(|&base| {
        let mut p = base;
        while p < g {
            p = p.saturating_mul(base);
        }
        p == g
    })
}

/// Checksum seed (metadata_csum): uses `s_checksum_seed` when present;
/// otherwise derives it from the UUID — `crc32c_le(~0, uuid)`, without a
/// final xor.
pub fn checksum_seed(sb: &SuperBlock) -> u32 {
    if sb.features.incompat & INCOMPAT_CSUM_SEED != 0 && sb.checksum_seed != 0 {
        sb.checksum_seed
    } else {
        crc32c_raw(0xFFFF_FFFF, &sb.uuid)
    }
}

pub fn uuid_display(sb: &SuperBlock) -> String {
    uuid_str(&sb.uuid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(compat: u32, incompat: u32, ro: u32) -> FeatureFlags {
        FeatureFlags {
            compat,
            incompat,
            ro_compat: ro,
        }
    }

    /// The regression behind the user's test disk: modern e2fsprogs (1.47+)
    /// marks ext4 volumes with `orphan_file` (ro_compat bit 16). The volume
    /// must open read-only (and for writing, too: the feature is known and
    /// the orphan file is ignored), never with the blanket refusal.
    #[test]
    fn orphan_file_is_a_known_ro_compat_feature() {
        let modern = flags(
            COMPAT_ORPHAN_FILE,
            INCOMPAT_EXTENTS | INCOMPAT_64BIT | INCOMPAT_FLEX_BG,
            RO_SPARSE_SUPER | RO_LARGE_FILE | RO_METADATA_CSUM | RO_ORPHAN_FILE,
        );
        let warns = check_support(modern, false, false).expect("modern ext4 must open read-only");
        assert!(warns.iter().any(|w| w.contains("orphan_file")));
        // Write mode is also fine: the bit is known and the file is ignored.
        let _ = check_support(modern, false, true).expect("modern ext4 must open for writing");
    }

    /// Unknown ro_compat bits do not refuse a READ open (that is what
    /// ro_compat means); they only refuse writing.
    #[test]
    fn unknown_ro_compat_reads_but_writes_are_refused() {
        let f = flags(
            0,
            INCOMPAT_EXTENTS | INCOMPAT_FLEX_BG,
            RO_SPARSE_SUPER | RO_METADATA_CSUM | (1 << 24), // bit we do not know
        );
        let warns = check_support(f, false, false).expect("unknown ro_compat must allow reading");
        assert!(warns.iter().any(|w| w.contains("read-only")));
        let err = check_support(f, false, true).expect_err("unknown ro_compat must refuse writing");
        assert!(matches!(err, FsError::Unsupported(m) if m.contains("read-only")));
    }

    /// Unknown incompat bits keep refusing even a read open.
    #[test]
    fn unknown_incompat_refuses_everything() {
        let f = flags(0, INCOMPAT_EXTENTS | (1 << 20), RO_SPARSE_SUPER);
        assert!(check_support(f, false, false).is_err());
        assert!(check_support(f, false, true).is_err());
    }
}
