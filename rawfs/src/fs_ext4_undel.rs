//! Deleted file recovery for ext2, ext3 and ext4. Read only: the volume is
//! never written; what is found is copied to a folder of the host.
//!
//! Where a deleted file can still be found:
//! - the inode table: a freed inode keeps its times, owner and, depending on
//!   who deleted the file, its block pointers or extents (ext2 and the
//!   e2fsprogs tools leave them; the Linux kernel zeroes them on ext3/ext4);
//! - the journal: older copies of the inode table block, of the directory
//!   blocks and of the indirect and extent blocks, taken from the log of
//!   JBD2 (also an external journal, and the fast commit area), show the
//!   inode as it was before it was deleted;
//! - directory blocks: an unlinked entry stays in the slack of the record
//!   before it, so the name and the parent can be read back;
//! - the extent header of a freed inode may be emptied while the entries stay.
//!
//! Every candidate is judged: its blocks are *fully recoverable* only when
//! none of them is taken now (current block bitmap, a live inode, metadata,
//! another deleted file that was written later); a file with some of its
//! blocks taken is *partly overwritten*; one with nothing left to read is
//! *metadata only*. Overwritten data is never presented as good: those
//! blocks are left out of the extracted file (read as zeros).

#[path = "fs_ext4_undel_dir.rs"]
mod dir;
#[path = "fs_ext4_undel_jrnl.rs"]
mod jrnl;
#[path = "fs_ext4_undel_map.rs"]
mod map;
#[path = "fs_ext4_undel_out.rs"]
mod out;
#[path = "fs_ext4_undel_scan.rs"]
mod scan;

use crate::fs_ext4::inode::Inode;

pub use map::Run;
pub use out::WriteReport;

/// How much of a deleted file can be had.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum State {
    /// Every block is free and unreferenced: the content is as it was.
    Recoverable,
    /// Some blocks are taken by something else now; the rest is intact.
    Partial,
    /// Nothing of the content can be read: name, times and owner only.
    MetadataOnly,
}

/// Where the inode that describes the file came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Origin {
    /// The freed inode in the inode table.
    InodeTable,
    /// An older copy of its inode table block in the journal.
    Journal,
    /// An inode record of the fast commit area.
    FastCommit,
}

/// File or folder.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// A regular file.
    File,
    /// A directory.
    Folder,
}

/// The size is a guess from the extents (the inode was emptied).
pub const NOTE_SIZE_ESTIMATED: u32 = 1;
/// The extents were read from the slots of an emptied header.
pub const NOTE_REMNANTS: u32 = 2;
/// The block count of the inode could not confirm that nothing is missing.
pub const NOTE_UNVERIFIED: u32 = 4;
/// Part of the block map or extent tree could not be read.
pub const NOTE_INCOMPLETE: u32 = 8;
/// The content is encrypted and is extracted as it is on disk (no key).
pub const NOTE_CIPHERTEXT: u32 = 16;
/// Some blocks were taken by another deleted file.
pub const NOTE_CONFLICT: u32 = 32;

/// One deleted file or folder found.
#[derive(Clone, Debug)]
pub struct Candidate {
    /// Position in the list the scan returned.
    pub id: usize,
    /// Inode number.
    pub ino: u32,
    /// `i_generation`: tells apart two files that had this number.
    pub generation: u32,
    /// Where the inode came from.
    pub origin: Origin,
    /// File or folder.
    pub kind: Kind,
    /// The name (`#<inode>` when none was found).
    pub name: String,
    /// A name was found.
    pub name_known: bool,
    /// The inode of the folder it was in (0 = unknown).
    pub parent: u32,
    /// The folder it was in, rebuilt (`""` = the root); `None` when the
    /// chain of folders above it is broken.
    pub dir: Option<String>,
    /// Size in bytes.
    pub size: u64,
    /// `mode` of the inode (type and permissions).
    pub mode: u16,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Last access, modification and change (seconds since 1970).
    pub atime: u32,
    /// Modification time.
    pub mtime: u32,
    /// Change time.
    pub ctime: u32,
    /// Deletion time (0 = not known).
    pub dtime: u32,
    /// How much can be recovered.
    pub state: State,
    /// 0 to 100.
    pub confidence: u8,
    /// `NOTE_*` bits.
    pub notes: u32,
    /// Blocks of content (within the size).
    pub blocks_total: u64,
    /// Of those, blocks that are taken by something else now (or could not be
    /// found).
    pub blocks_lost: u64,
    /// The content is encrypted.
    pub encrypted: bool,
    /// The data runs, by logical block; `lost` runs are not read.
    pub runs: Vec<Run>,
    /// Content kept in the inode (inline data).
    pub inline: Option<Vec<u8>>,
    /// The inode as recovered.
    pub inode: Inode,
}

impl Candidate {
    /// The whole path, `/dir/name`; with an unknown folder, `?/name`.
    pub fn full_path(&self) -> String {
        match &self.dir {
            Some(d) => format!("{}/{}", d, self.name),
            None => format!("?/{}", self.name),
        }
    }

    /// Whether `note` is set.
    pub fn has_note(&self, note: u32) -> bool {
        self.notes & note != 0
    }
}

/// The step of the scan being run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    /// Reading the journal.
    Journal,
    /// Reading the inode tables.
    Tables,
    /// Looking at the allocated inodes and folders.
    Live,
    /// Reading folder blocks for names.
    Names,
    /// Judging every candidate.
    Judging,
}

/// What the scan reports while it runs.
#[derive(Clone, Copy, Debug)]
pub enum Step {
    /// A new phase begins.
    Phase(Phase),
    /// Bytes of work to add to the total.
    Total(u64),
    /// Bytes of work done.
    Done(u64),
}

/// The scan calls this with each [`Step`]; answering `false` cancels it.
pub type Progress<'a> = &'a mut dyn FnMut(Step) -> bool;

/// Counts of what the journal still held.
#[derive(Clone, Copy, Debug, Default)]
pub struct JournalInfo {
    /// Transactions found whole in the log.
    pub transactions: u32,
    /// Inodes, names and ranges found in the fast commit area.
    pub fast_commit_records: usize,
}

/// The result of a scan.
#[derive(Debug, Default)]
pub struct Scan {
    /// Everything found, in inode order.
    pub candidates: Vec<Candidate>,
    /// Things worth telling (in English): a journal that could not be read,
    /// groups skipped.
    pub warnings: Vec<String>,
    /// The journal, if it was read.
    pub journal: Option<JournalInfo>,
    /// The scan was stopped before it ended.
    pub cancelled: bool,
}

/// Best name chosen by the scan for the file or folder of this inode, or
/// the placeholder.
pub fn placeholder_name(ino: u32) -> String {
    format!("#{ino}")
}
