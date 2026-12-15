//! fs_zfs_resume — the state an interrupted resumable receive (`zfs receive
//! -s`) leaves behind, and how the DSL operations treat it (`dmu_recv.c`,
//! `dsl_dataset.c`, `dsl_destroy.c`, `zfs_ioctl.c` of OpenZFS).
//!
//! # What is on disk
//!
//! `dmu_recv_begin_sync` makes the dataset that receives the stream and
//! marks it `DS_FLAG_INCONSISTENT`. For a stream into an existing filesystem
//! that is a clone of the "from" snapshot in a hidden child directory named
//! `%recv` (`recv_clone_name`); for a full stream into a new name it is the
//! dataset itself. With `-s` the dataset's own ZAP part (the object is made
//! "zapified") gets the fields below; nothing else changes: there is no pool
//! feature with a reference count for it (the feature table has none), and
//! the `extensible_dataset` feature that every ZAP-ified dataset relies on is
//! not counted per dataset. A finished receive removes most of the fields
//! but leaves the four `resume_*ok` flags on the dataset for good.
//!
//! A redacted stream also activates `com.delphix:redacted_datasets` on the
//! new dataset (an array of the redaction snapshots' guids, one reference of
//! the pool feature per dataset) and keeps the guids of the bookmark's
//! snapshots in `resume_redact_book_snaps`.
//!
//! # What the operations do
//!
//! - Snapshot: `dsl_dataset_snapshot_check_impl` refuses a dataset with
//!   `DS_FLAG_INCONSISTENT` with `EBUSY` (unless the receive itself takes the
//!   snapshot, `dmu_recv_end_sync`, which clears the flag and removes the
//!   fields). `dsl_dataset_snapshot_sync_impl` carries over the per-dataset
//!   features (the redaction array included, one more reference each), the
//!   remap dead list and a new ivset guid, and none of the resume fields.
//! - Clone: `dsl_dataset_create_sync_dd` copies the same features and the
//!   flags `INCONSISTENT | CI_DATASET` of the origin, never the resume fields.
//! - Destroy: `dsl_destroy_head_sync_impl` deactivates every per-dataset
//!   feature (the entry goes, the pool reference count drops by one), frees
//!   the bookmarks with their redaction lists and then the dataset object
//!   (`dmu_object_free_zapified`), which takes its resume fields with it.
//!   `dsl_destroy_head_check_impl` answers `EEXIST` for a directory with
//!   children, and the hidden `%recv` is one: `zfs_ioc_destroy` then destroys
//!   `<name>/%recv` first and `<name>` after it.
//! - A dataset with `DS_FLAG_INCONSISTENT` cannot be owned
//!   (`dsl_dataset_tryown`), so nothing is written into it.

use super::dmu::{Zap, ZapEntry};
use super::pool::Pool;
use super::dmu::Objset;
use crate::fs_core::Result;

/// The hidden child directory of an interrupted incremental receive.
pub const RECV_CLONE: &str = "%recv";

pub const RESUME_FROMGUID: &str = "com.delphix:resume_fromguid";
pub const RESUME_TONAME: &str = "com.delphix:resume_toname";
pub const RESUME_TOGUID: &str = "com.delphix:resume_toguid";
pub const RESUME_OBJECT: &str = "com.delphix:resume_object";
pub const RESUME_OFFSET: &str = "com.delphix:resume_offset";
pub const RESUME_BYTES: &str = "com.delphix:resume_bytes";
pub const RESUME_LARGEBLOCK: &str = "com.delphix:resume_largeblockok";
pub const RESUME_EMBEDOK: &str = "com.delphix:resume_embedok";
pub const RESUME_COMPRESSOK: &str = "com.delphix:resume_compressok";
pub const RESUME_RAWOK: &str = "com.datto:resume_rawok";
pub const RESUME_REDACT_BOOKMARK_SNAPS: &str = "com.delphix:resume_redact_book_snaps";
/// The per-dataset feature entry that holds the guids of the snapshots a
/// received dataset was redacted with (`redact_snaps` in a resume token).
pub const REDACTED_DATASETS: &str = "com.delphix:redacted_datasets";
/// Marks a snapshot received raw (`DS_FIELD_RAW_RECEIVED`).
pub const RAW_RECEIVED: &str = "org.openzfs:raw_received";
/// `DS_FIELD_IVSET_GUID`.
pub const IVSET_GUID: &str = "com.datto:ivset_guid";

/// Every field of the resume state. `dmu_recv_end_sync` removes fromguid,
/// toguid, toname, object, offset, bytes and resume_redact_book_snaps; the
/// four `*ok` flags stay on the finished dataset (a consistent dataset that
/// carries them is common) and vanish with it.
pub const RESUME_FIELDS: [&str; 11] = [
    RESUME_FROMGUID,
    RESUME_TONAME,
    RESUME_TOGUID,
    RESUME_OBJECT,
    RESUME_OFFSET,
    RESUME_BYTES,
    RESUME_LARGEBLOCK,
    RESUME_EMBEDOK,
    RESUME_COMPRESSOK,
    RESUME_RAWOK,
    RESUME_REDACT_BOOKMARK_SNAPS,
];

/// Whether `name` is a field of the resume state.
pub fn is_resume_field(name: &str) -> bool {
    RESUME_FIELDS.contains(&name)
}

/// The state of an interrupted receive (the fields of the resume token,
/// `get_receive_resume_token_impl`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResumeState {
    /// Guid of the snapshot an incremental stream starts from (0: full).
    pub from_guid: u64,
    /// Guid and name of the snapshot being received.
    pub to_guid: u64,
    pub to_name: String,
    /// Where the receive stopped: object, byte offset and bytes received.
    pub object: u64,
    pub offset: u64,
    pub bytes: u64,
    pub large_blocks: bool,
    pub embed_data: bool,
    pub compressed: bool,
    pub raw: bool,
    /// Guids of the snapshots the stream is redacted with.
    pub redact_snaps: Vec<u64>,
    /// Guids of the snapshots of the redaction bookmark to make at the end.
    pub redact_book_snaps: Vec<u64>,
}

fn text(e: &ZapEntry) -> String {
    let raw: Vec<u8> = if e.bytes.is_empty() {
        e.values.iter().map(|&v| v as u8).collect()
    } else {
        e.bytes.clone()
    };
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

impl ResumeState {
    /// The state held by the ZAP part of a dataset object, if it has one:
    /// `dsl_dataset_has_resume_receive_state` is the presence of
    /// `resume_toguid`.
    pub fn from_entries(entries: &[ZapEntry]) -> Option<ResumeState> {
        let get = |n: &str| entries.iter().find(|e| e.name == n.as_bytes());
        let num = |n: &str| get(n).map_or(0, |e| e.first());
        get(RESUME_TOGUID)?;
        let arr = |n: &str| get(n).map(|e| e.values.clone()).unwrap_or_default();
        Some(ResumeState {
            from_guid: num(RESUME_FROMGUID),
            to_guid: num(RESUME_TOGUID),
            to_name: get(RESUME_TONAME).map(text).unwrap_or_default(),
            object: num(RESUME_OBJECT),
            offset: num(RESUME_OFFSET),
            bytes: num(RESUME_BYTES),
            large_blocks: get(RESUME_LARGEBLOCK).is_some(),
            embed_data: get(RESUME_EMBEDOK).is_some(),
            compressed: get(RESUME_COMPRESSOK).is_some(),
            raw: get(RESUME_RAWOK).is_some(),
            redact_snaps: arr(REDACTED_DATASETS),
            redact_book_snaps: arr(RESUME_REDACT_BOOKMARK_SNAPS),
        })
    }
}

/// The resume state of the dataset object `ds_obj`, read from the pool.
pub fn read_state(pool: &Pool, mos: &Objset, ds_obj: u64) -> Result<Option<ResumeState>> {
    let Ok(z) = Zap::open_obj(pool, mos, ds_obj) else {
        // not zapified: a dataset without any ZAP part has no resume state
        return Ok(None);
    };
    Ok(ResumeState::from_entries(&z.entries()?))
}

impl super::ZfsFs {
    /// The state of an interrupted `zfs receive -s` into the filesystem at
    /// `path` (its resume token, decoded): the dataset's own fields (a full
    /// stream into a new name), else those of its hidden `%recv` child (an
    /// incremental stream). `None` when no receive was interrupted.
    pub fn resume_state(&self, path: &str) -> Result<Option<ResumeState>> {
        let r = self.resolve(path)?;
        let super::View::Head(i) = r.view else {
            return Ok(None);
        };
        let d = &self.datasets[i];
        if let Some(s) = read_state(&self.pool, &self.mos, d.ds.obj)? {
            return Ok(Some(s));
        }
        if d.dir.child_zap == 0 {
            return Ok(None);
        }
        let kids = Zap::open_obj(&self.pool, &self.mos, d.dir.child_zap)?;
        let Some(e) = kids.lookup(RECV_CLONE.as_bytes())? else {
            return Ok(None);
        };
        let rd = super::read_dir_obj(&self.pool, &self.mos, e.first())?;
        if rd.head_dataset == 0 {
            return Ok(None);
        }
        read_state(&self.pool, &self.mos, rd.head_dataset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_zfs::zapw;

    fn text_entry(name: &str, s: &str) -> ZapEntry {
        let mut v: Vec<u64> = s.bytes().map(u64::from).collect();
        v.push(0);
        zapw::entry_ints(name.as_bytes(), 1, &v)
    }

    #[test]
    fn the_state_is_what_a_receive_begin_writes() {
        // dmu_recv_begin_sync with -s: fromguid, toguid, toname, object 1,
        // offset 0, bytes 0, then one flag per stream feature
        let e = vec![
            zapw::entry_u64(RESUME_FROMGUID.as_bytes(), 11),
            zapw::entry_u64(RESUME_TOGUID.as_bytes(), 22),
            text_entry(RESUME_TONAME, "tank/fs@snap"),
            zapw::entry_u64(RESUME_OBJECT.as_bytes(), 1),
            zapw::entry_u64(RESUME_OFFSET.as_bytes(), 0),
            zapw::entry_u64(RESUME_BYTES.as_bytes(), 0),
            zapw::entry_u64(RESUME_LARGEBLOCK.as_bytes(), 1),
            zapw::entry_u64(RESUME_COMPRESSOK.as_bytes(), 1),
            zapw::entry_ints(RESUME_REDACT_BOOKMARK_SNAPS.as_bytes(), 8, &[5, 6]),
            zapw::entry_ints(REDACTED_DATASETS.as_bytes(), 8, &[7, 8, 9]),
        ];
        let s = ResumeState::from_entries(&e).unwrap();
        assert_eq!(s.from_guid, 11);
        assert_eq!(s.to_guid, 22);
        assert_eq!(s.to_name, "tank/fs@snap");
        assert_eq!((s.object, s.offset, s.bytes), (1, 0, 0));
        assert!(s.large_blocks && s.compressed && !s.embed_data && !s.raw);
        assert_eq!(s.redact_book_snaps, vec![5, 6]);
        assert_eq!(s.redact_snaps, vec![7, 8, 9]);
    }

    #[test]
    fn no_toguid_no_state() {
        // dsl_dataset_has_resume_receive_state looks at resume_toguid only
        let e = vec![zapw::entry_u64(RESUME_OBJECT.as_bytes(), 3)];
        assert!(ResumeState::from_entries(&e).is_none());
        assert!(ResumeState::from_entries(&[]).is_none());
    }

    #[test]
    fn the_field_names_are_those_of_dsl_dataset_h() {
        assert!(is_resume_field("com.delphix:resume_toguid"));
        assert!(is_resume_field("com.datto:resume_rawok"));
        assert!(!is_resume_field("com.delphix:bookmarks"));
        assert!(!is_resume_field(REDACTED_DATASETS));
        assert_eq!(RESUME_FIELDS.len(), 11);
        assert_eq!(RECV_CLONE, "%recv");
    }
}
