//! HFS+ external journal: a journal info block with `kJIJournalOnOtherDeviceMask`
//! (and without `kJIJournalInFSMask`) says the journal lives on another
//! device, at `offset` bytes from the start of that device and `size` bytes
//! long (xnu `hfs_early_journal_init` / `journal_open` on the journal vnode;
//! `ext_jnl_uuid` names the media on a Mac). The journal itself (header,
//! block lists, checksums, commit order) is the one of the internal journal
//! (`fs_hfsplus_journal.rs`); only the device it is read from and written to
//! differs.
//!
//! The application finds that device as it finds the journal of an ext4
//! volume (`app_members.rs`): among the disks, partitions and image files
//! around, the one that holds a valid journal header of the size the info
//! block names, at the place the info block names.

use crate::disk::DiskSource;
use crate::fs_core::Result;
use crate::fs_engine::Engine;
use crate::fs_hfsplus::format::{SIG_HFS, SIG_HFSPLUS, VOL_JOURNALED, VolumeHeader, be16, be32};
use crate::fs_hfsplus::journal::{InfoBlock, JIB_IN_FS, JIB_NEED_INIT, JIB_ON_OTHER_DEVICE, JournalHeader};

/// Where the external journal of a volume is, as its info block says.
#[derive(Debug, Clone)]
pub struct ExtJournal {
    /// Byte offset of the journal from the start of the journal device.
    pub offset: u64,
    /// Bytes of the journal.
    pub size: u64,
    /// `ext_jnl_uuid` of the info block (lower case; empty when unset).
    pub uuid: String,
    /// The info block says the journal was never initialized.
    pub need_init: bool,
}

/// The external journal the HFS+ volume at `base` of `src` names, if it has
/// one (journaled, journal on another device, location plausible).
pub fn external_journal(src: &dyn DiskSource, base: u64) -> Option<ExtJournal> {
    let mut head = [0u8; 512];
    crate::disk::read_exact_at(src, base + 1024, &mut head).ok()?;
    let mut embed = 0u64;
    if be16(&head, 0) == SIG_HFS {
        if be16(&head, 0x7C) != SIG_HFSPLUS {
            return None;
        }
        let al_blk_size = u64::from(be32(&head, 0x14));
        let al_bl_st = u64::from(be16(&head, 0x1C));
        let start = u64::from(be16(&head, 0x7E));
        if al_blk_size == 0 || !al_blk_size.is_multiple_of(512) {
            return None;
        }
        embed = al_bl_st * 512 + start * al_blk_size;
        crate::disk::read_exact_at(src, base + embed + 1024, &mut head).ok()?;
    }
    let vh = VolumeHeader::parse(&head).ok()?;
    if vh.attributes & VOL_JOURNALED == 0 || vh.block_size == 0 {
        return None;
    }
    let jib_at = base
        .checked_add(embed)?
        .checked_add(u64::from(vh.journal_info_block).checked_mul(u64::from(vh.block_size))?)?;
    let mut b = [0u8; 512];
    crate::disk::read_exact_at(src, jib_at, &mut b).ok()?;
    let jib = InfoBlock::parse(&b);
    if jib.flags & JIB_ON_OTHER_DEVICE == 0 || jib.flags & JIB_IN_FS != 0 {
        return None;
    }
    if jib.size < 4096 || jib.offset.checked_add(jib.size).is_none() {
        return None;
    }
    Some(ExtJournal {
        offset: jib.offset,
        size: jib.size,
        uuid: jib.ext_uuid,
        need_init: jib.flags & JIB_NEED_INIT != 0,
    })
}

/// Whether the device `dev`, from `off` on, holds the journal `ext` names: a
/// journal header of the size of the info block at the offset it names. A
/// journal the info block calls uninitialized has no header to recognize
/// (on a Mac only the media UUID of the info block tells the device, and a
/// file or partition has none): no device is picked for it by guessing, the
/// caller must give it to `open_with_journal`.
pub fn is_journal_device(dev: &dyn DiskSource, off: u64, ext: &ExtJournal) -> bool {
    let Some(at) = off.checked_add(ext.offset) else { return false };
    let Some(end) = at.checked_add(ext.size) else { return false };
    if dev.size().is_ok_and(|n| n < end) {
        return false;
    }
    let mut hb = [0u8; 512];
    if crate::disk::read_exact_at(dev, at, &mut hb).is_err() {
        return false;
    }
    if ext.need_init {
        return false;
    }
    matches!(JournalHeader::parse(&hb), Ok(Some(h)) if h.size == ext.size)
}

/// Opens the HFS+ volume at `base` of `src` with its external journal on
/// `journal` (the device and where the journal partition starts on it).
pub fn open_with_journal(
    src: Box<dyn DiskSource>,
    base: u64,
    journal: Option<(Box<dyn DiskSource>, u64)>,
    writable: bool,
) -> Result<Box<dyn Engine>> {
    Ok(Box::new(crate::fs_hfsplus::HfsPlus::open_journal_dev(src, base, writable, journal)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem(Vec<u8>);

    impl DiskSource for Mem {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let at = (offset as usize).min(self.0.len());
            let n = buf.len().min(self.0.len() - at);
            buf[..n].copy_from_slice(&self.0[at..at + n]);
            Ok(n)
        }
        fn size(&self) -> std::io::Result<u64> {
            Ok(self.0.len() as u64)
        }
    }

    fn header(size: u64) -> Vec<u8> {
        let h = JournalHeader {
            little: true,
            start: 512,
            end: 512,
            size,
            blhdr_size: 16384,
            jhdr_size: 512,
            sequence: 7,
        };
        let mut b = h.bytes();
        b.resize(512, 0);
        b
    }

    #[test]
    fn journal_device_is_told_by_header_and_size() {
        let ext = ExtJournal { offset: 4096, size: 1 << 20, uuid: String::new(), need_init: false };
        let mut dev = vec![0u8; 4096 + (1 << 20)];
        dev[4096..4096 + 512].copy_from_slice(&header(1 << 20));
        assert!(is_journal_device(&Mem(dev.clone()), 0, &ext));
        // Another size, a short device or no header: not the journal device.
        let other = ExtJournal { size: 1 << 19, ..ext.clone() };
        assert!(!is_journal_device(&Mem(dev.clone()), 0, &other));
        assert!(!is_journal_device(&Mem(dev[..8192].to_vec()), 0, &ext));
        assert!(!is_journal_device(&Mem(vec![0u8; dev.len()]), 0, &ext));
        // A journal never initialized has nothing to recognize it by.
        let fresh = ExtJournal { need_init: true, ..ext };
        assert!(!is_journal_device(&Mem(vec![0u8; dev.len()]), 0, &fresh));
        assert!(!is_journal_device(&Mem(dev), 0, &fresh));
    }
}
