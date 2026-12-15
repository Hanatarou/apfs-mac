//! Raw FS Manager — user-mode reader and writer for Linux filesystems.
//!
//! This crate is the engine: disk access, filesystem engines (ext2/3/4 and
//! btrfs, both read AND write), localization, settings and the application
//! state the GUI drives. It follows a single-crate layout:
//!
//! - [`disk`] — user-mode access to images and raw devices (`\\.\PHYSICALDRIVE`,
//!   `/dev/sdX`), GPT/MBR partition scanning, filesystem probing.
//! - [`diskenum`] — the disks offered in the drop list, enumerated with
//!   zero-access handles (no Administrator rights needed to list).
//! - [`fs_core`] — shared types: errors, entries, the `FileSystem` trait.
//! - [`fs_ext4`] — ext2/3/4 reader and writer (block/inode/directory layer).
//! - [`fs_btrfs`] — btrfs reader and writer (COW transaction engine).
//! - [`fs_engine`] — the common interface and registry of the other engines:
//!   [`fs_xfs`], [`fs_f2fs`], [`fs_hfsplus`], [`fs_ufs`], [`fs_apfs`], [`fs_zfs`].
//! - [`vdev_lvm`] — LVM2 volume groups as stacked virtual block devices
//!   (linear, striped, mirror, raid1, thin), over any `DiskSource`.
//! - [`lang`] — localization (TOML dictionaries in `lang/`).
//! - [`theme`] — the theme choice shared with the GUI.
//! - [`settings`] — portable INI settings file next to the executable.
//! - [`app`] — application state and actions (engine glue).
//!
//! The Windows GUI lives in the binary (`src/bin/`), painted directly with
//! GDI/GDI+ like a system program; it calls into this crate only.
//!
//! Code and comments are always in English; user-facing strings go through
//! the localization layer.

#![deny(unsafe_code)]
// The single scoped exceptions are `diskenum`'s and `disk`'s Windows FFI
// (windows-sys): zero-access handles and two geometry ioctls, `volume_lock`'s
// volume locks and `imaging`'s sparse-file calls, each call SAFETY-commented.
#[warn(missing_docs)]
pub mod app;
#[warn(missing_docs)]
pub mod lang;
pub mod perm;
#[warn(missing_docs)]
pub mod settings;
#[warn(missing_docs)]
pub mod theme;

pub mod applog;
pub mod crypto;
pub mod disk;
pub mod diskenum;
pub mod elevate;
pub mod editing;
pub mod fs_acl;
pub mod fs_kauth;
pub mod fs_apfs;
pub mod fs_btrfs;
pub mod fs_core;
pub mod fs_crypt;
pub mod fs_engine;
pub mod fs_ext4;
pub mod fs_f2fs;
pub mod fs_romfs;
pub mod fs_reiserfs;
pub mod fs_reiser4;
pub mod fs_hfs;
pub mod fs_hfsplus;
pub mod fs_ufs;
pub mod fs_luks;
pub mod fs_xfs;
pub mod fs_zfs;
pub mod imaging;
pub mod volume_lock;
pub mod vdev_lvm;
pub mod vdev_md;

pub use app::{App, LogKind};

/// Application identity used in window titles and the About page.
pub const APP_NAME: &str = "Raw FS Manager";

/// Current application version. The program is not released yet, so every
/// build is 1.0.0.0 (four numbers, like the version resource of the exe);
/// only the letter of the source zip advances between revisions.
pub const APP_VERSION: &str = "1.0.0.0";

/// One-line description of what the app does, localized at call time.
pub const APP_TAGLINE_KEY: &str = "app.tagline";
