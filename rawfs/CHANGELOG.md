# Changelog

All notable changes to Raw FS Manager are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.0.0] - Initial release

First version. Raw FS Manager is a small native Windows program (one `.exe`,
no driver, nothing mounted) that **reads and writes** Linux, BSD and Apple
file systems straight from a physical disk or a disk image. Every volume opens
read-only; writing needs the **Write** switch and a confirmation. RomFS,
ReiserFS 3 and Reiser4 are read-only engines: they never write.

Every write path is tested against the real checker of its file system, and,
where a virtual machine is available, against the real kernel (mount and read
back), with writes cut at every step, random write and delete workouts compared
with a model, and corrupted images that must give errors, never a crash.

### General

- Disks and partitions listed one per row (GPT, MBR with logical partitions),
  raw disk images, spanned images, volumes made of several devices, Linux
  software RAID (mdadm) arrays assembled from their members.
- Browse, preview (text or hex), extract, import (drag and drop both ways),
  new folder, delete, rename and move with a conflict window (replace, keep
  both, skip, cancel), symbolic and hard links, verify (SHA-256) and compare.
- Properties window: permissions (boxes, octal, `ls -l` text), owner by
  name, immutable and append-only marks, extended attributes, on many entries
  at once. Each file system greys out the parts it does not keep (classic HFS:
  no permissions, owner or append-only; only the locked mark and Finder info).
- Drops take real files and virtual files alike (OLE drop target on every window): files dragged from another program, or from another running instance of this one, are imported into the open volume (Write on) with the same confirmation, conflict window and progress, folders and nested paths included; the stream of each file is read a piece at a time and only when it is imported, so the program that offers it extracts only what is read. A folder row under the cursor is highlighted and receives the drop; Explorer keeps working as before. A slow second click on the only selected row (after the double-click time, without moving) starts the in-place rename like F2.
- Settings file (`RawFSManager.ini`): language, theme, which panels are open
  and the window place. Write mode and reading a dirty volume always start off.
- Edit in place: double click a file (Write on) to extract it to a private temp
  folder, open it in its own program and put every save back into the volume
  as one change. Files of 512 MB or more ask for confirmation, and the free
  space of the temp disk is checked first.
- LUKS containers (LUKS1 and LUKS2) opened with a passphrase or key file,
  with the file system inside handled like any other volume.
- Encrypted folders and volumes where the format allows it (see each file
  system); the secret stays in memory only.
- A refused write lists every reason that applies to the volume; the volume information window shows what blocks writing (reasons, journal state, features) in red, with a note.
- Volume information window, diagnostic log without file names, light and dark
  themes, 10 languages (machine translated, not reviewed by native speakers).

### Disk images

- Create disk image (program menu, works from the start page): copies the open
  volume, the open source, any disk, any Windows volume or any file into a raw
  `.img`, with progress (bytes, speed, time left), Cancel, and an optional
  split into parts of N MiB (`.001`, `.002`, …) that opens back as one
  read-only image.
- Written to `.part` files and renamed at the end: a cancel or an error leaves
  no half file. Blocks that cannot be read are retried in smaller blocks (down
  to a sector, three tries) and zero-filled; the number of lost sectors and the
  first offsets are always reported.
- SHA-256 of the data computed during the copy, and an optional verify pass
  that reads the image back and compares it. Blocks of zeros are not written
  on file systems with sparse files, and are written on the others.
- Refuses to write the image to the disk it reads from, or over its own source.

### Write mode on disks and partitions

- Before write mode is enabled, the Windows volumes that overlap the range are
  locked and dismounted (`FSCTL_LOCK_VOLUME`, `FSCTL_DISMOUNT_VOLUME`) and held
  until write mode is turned off or the volume is closed; a volume that is the
  target is locked on the writing handle; writing handles ask for
  `FSCTL_ALLOW_EXTENDED_DASD_IO`. If a lock cannot be obtained, write mode is
  refused with a clear message. User mode only, no driver.
- The write confirmation and the volume information window say what else uses
  the disk or image: Windows volumes mounted on it, another process (found with
  a sharing check and the Restart Manager), a virtual machine disk file locked by
  a hypervisor, or a running hypervisor that may have the disk attached.

### ext2, ext3, ext4

Does:

- Reads and writes all three, including block-mapped files, extents, inline
  data, large directories with hash-tree index, `bigalloc` (with or without
  `extents`), `meta_bg`, `ea_inode`, quota (usage kept in step), `casefold` (ASCII names),
  `large_dir`, `sparse_super2`, 32 and 64-bit group descriptors, volumes with
  no journal, and `metadata_csum` with its seed.
- Replays the journal; every change is one JBD2 transaction.
- Claims and keeps alive multi-mount protection (`mmp`) the way the kernel does.
- Reads and writes fscrypt folders (v1 and v2) after a key is given: new
  files, folders and links are encrypted with the policy of their folder
  (AES-256-XTS contents, AES-256-CTS and AES-128-CTS names, the keyed hash of
  encrypted and casefolded folders), names move and are removed inside the
  tree, and `write_range` changes a file over any byte range (each block is
  enciphered with the tweak of its own number). A locked folder, or a policy
  mode that cannot be read back, is refused.
- `bigalloc` volumes without `extents`: the kernel will not mount one
  read-write (`Can't support bigalloc feature without extents feature`),
  `mke2fs` will not make one and `e2fsck` reports every block-mapped inode on
  it, so there is no valid block-mapped layout to write. The first write
  turns `extents` on, as `tune2fs -O extents` does (in the same journal
  transaction); new content is written with extents, block-mapped content that
  was already there is read, replaced and removed, and a block-mapped folder
  gets an extent tree when it grows. Truncating keeps a cluster that still
  holds a kept block.
- Extended attribute values that do not fit in the inode or in one block: the
  volume gets `ea_inode` when it lacks it (superblock flag, journalled, with
  the checksum), the value goes to an inode of its own (flag `EA_INODE_FL`,
  hash of the value, reference count, freed with its last owner; block-mapped
  on a volume without extents) and, when the names and values together would
  still pass one block, the largest values move to inodes too. A value above
  64 KiB (`XATTR_SIZE_MAX`) is refused, as the kernel does.
- Reads fscrypt folders (v1 and v2) after a key is given.
- Recovers deleted files (see Deleted file recovery below).

Does not:

- Write fs-verity sealed files (the format makes them immutable).
- Write `bigalloc` volumes with a non-zero first data block (the kernel
  refuses that geometry too).
- Repair damaged volumes.

### Deleted file recovery

Works on ext2, ext3 and ext4 volumes, opened read-only or read-write; the
volume is only read and the files are copied to a Windows folder.

- Menu command "Recover deleted files..." with a progress window that can be
  cancelled, and a list window: name, folder, size, deletion time, owner, state
  and confidence; filter by name, sort by any column, multiple selection,
  "select all recoverable".
- Freed inodes of the inode tables (deletion time set, no links, file or
  folder), with the block pointers, extents and size they still hold.
- The JBD2 journal (internal, external and the fast commit area) for older
  copies of inode table blocks, folder blocks and bitmaps; this is where the
  inode is found when Linux emptied it (ext4 zeroes extents, ext3 the indirect
  pointers). Only committed transactions with a valid checksum count.
- Names and parent folders from the slack of folder blocks (also inline-data
  folders and hash-tree leaves); the path is rebuilt where the folders above
  still exist.
- Classic ext2/ext3 block maps (direct, single, double and triple indirect) and
  extent trees; emptied extent headers whose entries remain are read after the
  `eh_max`, `eh_depth` and block-range checks, and the size is estimated.
- Every file is judged against the current block bitmap, the blocks of live
  inodes, the metadata areas and other deleted files: Recoverable, Partly
  overwritten or Metadata only, with a confidence. Overwritten blocks are never
  passed off as data: they are written as zeros and the file name gets a
  "(partial)" mark.
- Extraction reads the blocks directly; sparse parts stay sparse; the size is
  the one of the recovered inode; encrypted content is copied as ciphertext
  unless the key is loaded.
- Does not: bring back content whose blocks were reused, or the block list of an
  inode that Linux emptied when no journal copy of it is left (the format
  keeps only the name, dates and owner then).

### btrfs

Does:

- Reads and writes with copy-on-write: only the changed tree blocks are
  written, superblocks last, both copies of a DUP block.
- Subvolumes and snapshots, reflinks, hard links; compressed files (zlib, LZO,
  zstd) read, replaced and deleted.
- Verifies and writes all four checksum types (CRC32C, xxHash, SHA-256,
  BLAKE2b), and keeps the extent, checksum, free-space and block-group trees.
- Volumes over several devices: single, DUP, RAID0, RAID1, RAID10, RAID1C3,
  RAID1C4, RAID5 and RAID6.

Does not:

- Write `extent_tree_v2` or `raid_stripe_tree` volumes (the on-disk format is
  not frozen; they mount in Linux only with experimental support).
- Write fscrypt-encrypted btrfs content (not in the mainline kernel).
- Close the RAID5/6 write hole (btrfs itself has it).

### XFS

Does:

- Reads V4 and V5: every directory form, every attribute form, sparse and
  unwritten extents, reflink, finobt, rmapbt, bigtime, nrext64.
- Writes V4 and V5 volumes through the XFS log; every change is one
  transaction, and a cut gives the old or the new state. On V4, version 1
  inodes are rewritten as version 2 (the NLINK bit is added), and the
  attribute and attr2 bits are added with the first attribute fork, with
  `sb_bad_features2` kept equal to `sb_features2`, as the kernel does.
- Keeps parent pointers (`XFS_SB_FEAT_INCOMPAT_PARENT`, attribute namespace
  `XFS_ATTR_PARENT`, records of parent inode, generation and name, hashed
  like the kernel) on create, hard link, unlink, rename and delete, in the
  same transaction as the directory change; logs with attribute intent items
  (`XFS_LI_ATTRI` and `XFS_LI_ATTRD`) are replayed when every intent has its
  done item.
- Redoes unfinished logged attribute operations (an ATTRI item without its
  ATTRD: set, remove, replace, parent pointer set, remove and replace) at log
  recovery, as the kernel's `xfs_attr_recover_work` does: the item is
  validated like `xfs_attri_validate`, every `XFS_DAS_*` state of
  `xfs_attr_set_iter` (shortform, leaf and node, with remote values and
  `INCOMPLETE` entries) ends in the same fork, and all intents are applied in
  one transaction whose commit also makes the log clean, so a cut at any point
  is recovered again. A dirty log is shown as if recovery had completed them.
- Writes logs down to a few blocks: the records, padding unit and margins
  scale with the log, the cycle numbers wrap correctly, and a change that
  cannot fit is refused before anything is written.
- Creates reflink copies inside a volume: the copy shares the extents of the
  source (refcount btree records inserted, split and merged, reverse-map
  records added for the copy, the reflink flag set on both inodes), in one
  transaction; offered as "Copy here (reflink)" in the Explorer menu.

Does not:

- Write V4 volumes that the kernel itself refuses (version 1 directories, no
  unwritten-extent flag, the shared-superblock flag, the old parent bit in
  `sb_features2`), or V4 volumes with unchecked quota.
- Create reflinks on volumes made without the reflink feature: turning it on
  needs a refcount btree root in every allocation group, which only
  `xfs_repair -c reflink=1` builds with the full accounting. Files on a
  realtime device cannot be reflinked either (no refcount btree for it).
- Replay logs with unfinished extent free, rmap, refcount or bmap intent
  items, quota items or other item types that only the kernel replays.

### F2FS

Does:

- Reads and writes out of place with one checkpoint per change; 4 KiB and
  larger block sizes the kernel accepts, compressed files (LZO, LZO-RLE, LZ4,
  ZSTD), inline data, casefold folders, project quota, ACLs and xattrs.
- Recovers from fsync roll-forward the way the kernel does.
- Reads fscrypt folders after a key is given.

Does not:

- Write volumes with the `ro` feature flag, or volumes of 2^32 blocks or
  more: block addresses are 32 bits in the format (NAT `block_addr`, `i_addr`,
  node footers; the kernel's `F2FS_MAX_SEGMENT` is the same limit), which is
  16 TiB with 4 KiB blocks (the only size the kernel mounts) and 64 TiB with
  16 KiB blocks. Every size below the limit is written, for every block size.
- Run the background garbage collector (that is the mounted kernel's job; the
  writer cleans on demand before a write).

### HFS+ and HFSX

Does:

- Reads wrappers, hard links, compressed files (decmpfs), resource forks,
  extended attributes and ACL attributes.
- Writes journaled volumes, keeping the journal and the catalog, extents,
  attributes and allocation files consistent.
- Shows macOS ACLs as POSIX ACLs (`system.posix_acl_access` and
  `system.posix_acl_default`) and turns a POSIX ACL that is set into the
  macOS entries that stand for it, in the same record, with the permission
  bits and inheritance macOS uses (checked by `fsck.hfsplus`).
- Works with an external journal (journal info block flagged "on another
  device"): the journal device is found beside the volume by the journal
  header at the place the info block names, and the journal is replayed and
  written there in the order of the internal one.
- Shows every entry of a macOS ACL, deny and audit ones included, as text
  (`group:staff deny read`) in the permissions window (also for APFS), read
  only; entries of a POSIX ACL edit are merged without touching them.

Does not:

- Read or write content protected with a device class key (the file key is
  wrapped by hardware keys); the attribute is only preserved.
- Handle extended timestamps: the format has none (dates are 32-bit seconds
  since 1904, to 2040; bit 29 of the volume attributes is not defined in
  Apple's `hfs_format.h` or TN1150, so a volume with it set stays read only).
- Express deny entries for groups, audit entries or rights beyond read, write
  and execute as POSIX; they stay in the raw attribute, setting a POSIX ACL
  leaves them where they are, and the permissions window shows them.

### Classic HFS (Mac OS Standard)

Does:

- Reads and writes data and resource forks, MacRoman names and the extents
  overflow file; the master directory block is the commit point.

Does not:

- Handle data forks above 2 GiB or volumes above 65535 allocation blocks.
- Have links, owners, modes or ACLs (the format has none).

### UFS1 and UFS2

Does:

- Reads FreeBSD, NetBSD and OpenBSD layouts, little and big endian, UFS1,
  UFS2 and the 4.2BSD format.
- Writes them in soft-updates order, including UFS2 extended attributes,
  NFSv4 ACLs and gjournal volumes; big-endian writes are judged by two
  independent checkers.

- Writes 4.2BSD volumes with several cylinders per group and rotational
  positions, and pre-FreeBSD 5 layouts (old 32-bit superblock fields, `ocg`
  cylinder groups): `cg_btot` and `cg_b` stay exact on every allocation and
  free, as NetBSD's `fsck_ffs` pass 5 recomputes them.
- Writes volumes with snapshots: a block is copied into every snapshot before
  it changes (BLK_NOCOPY and BLK_SNAP markers kept), blocks of deleted files
  go to the snapshots that need them, and removing a snapshot frees what it
  held.
- Replays a dirty NetBSD WAPBL log and writes each change as one WAPBL
  transaction (headers, block, revocation and inode records, head and tail),
  with the log taken from `fs_journallocs`, in the file system or at its end.
- Writes through WAPBL logs of any size the kernel accepts (down to 64 KiB;
  below 128 KiB too), refusing a change only when its worst case cannot fit
  the circular buffer; replays any log with a valid header.
- Cleans the unlinked inodes of a replayed log in the same ordered sequence as
  the replay: blocks home, one header write that keeps the list of unlinked
  inodes, the clean-up transactions (each re-listing what is left), then the
  empty list, so a cut at any point replays the same blocks and list again.

Does not:

- Write volumes whose rotational tables or snapshot block maps are damaged
  (refused with the reason), or whose WAPBL log is smaller than the 64 KiB
  (`MAXPHYS`) every NetBSD kernel needs in `wapbl_start` (read and replayed,
  not written).
- Use the static `fs_postbl` and `fs_rotbl` tables to place blocks (they are
  checked, never changed); `wc_checksum` is written as 0, as the NetBSD
  kernel does.

### APFS

Does:

- Reads checkpoints, snapshots, clones, compressed files (decmpfs), multiple
  volumes, case-sensitive and case-insensitive volumes, Fusion drives.
- Writes copy-on-write with one checkpoint per change, including extended
  attributes, resource forks and clone-safe deletion.
- Keeps the folder statistics macOS maintains (child count and size of a
  folder, also with a second folder below it that keeps its own) exact when
  files are created, overwritten, deleted, moved in or out and renamed. The
  result is checked by Apple's own `fsck_apfs`, which also rejects a wrong
  count or size.
- Moves a folder that keeps statistics of its own to where they differ: the
  records of the folders it leaves lose what it holds, those of the folders
  it joins gain it, and its own record keeps its counts and is chained to
  the nearest record of its new place. A file counts once, in the statistics
  of the folder of its first name; a hard link in a folder whose statistics
  differ changes no record, and when removing names makes another folder
  hold the first name, the file moves from the records of the old place to
  those of the new one. The images of these changes are kept for Apple's
  `fsck_apfs` (`RAWFS_JUDGE_OUT`, `tools/macos-sample`).
- Reads encrypted volumes with the passphrase or the personal recovery key
  (the key window): the container keybag and the volume keybag (AES-XTS with
  the UUID of their owner), the key encryption key from PBKDF2-HMAC-SHA256
  and the RFC 3394 key wrap, the volume key (128 bit records with the second
  half derived by SHA-256 as macOS does), file data and encrypted tree nodes
  with AES-128-XTS in 512 byte units, the passphrase hint and the choice of
  the user shown in the window. The keys and the decrypted blocks are erased
  when the volume is closed, and a wrong secret changes nothing. Encrypted
  volumes are never written.
- Reads sealed system volumes (integrity metadata, hashed index nodes, file
  extent tree) and says when the seal is broken; they are never written.
- Writes volumes made by macOS (access lists, clones, hard links, compressed
  files, sparse files) and fresh ones; both pass `fsck_apfs`.
- Reads and writes purgeable files the way macOS does (mark and record in the
  purgeable folder; rename, move, chmod, chown and attributes keep the mark;
  overwrite, append, truncate and delete end it; a second name and its removal
  change the flags as macOS changes them), and folders marked with
  `apfs.util -m -pdir`: files made in them or moved into them become purgeable
  with the flags of every verb macOS accepts. `fsck_apfs` does not check this,
  so it was checked by macOS itself on the written volumes: `apfs.util -Z`
  shows the same flags for what the engine made as for what macOS made, `-G`
  counts them, and `-P` purges exactly the ones it should.
- Keeps pinned files pinned: files created in Preboot and VM volumes get the
  flag macOS gives them, and on a Fusion drive a pinned file stays on its
  device (main or second tier) and a write that does not fit there fails
  instead of moving.
- Shows macOS access lists as POSIX ACLs and turns a POSIX ACL that is set
  into the entries that stand for it, with the permission bits, inheritance
  and mask macOS applies. Checked on a real Mac: `ls -le` shows the entries,
  access as another user follows them, and new files inherit the folder's
  entries; `fsck_apfs` accepts the volume.

Does not:

- Write to sealed or encrypted volumes (writes are refused with the reason),
  or read encrypted volumes whose keys are bound to the hardware of the Mac
  that made them (the class keys live in the Secure Enclave, not on disk).
- Show deny entries for groups, audit entries, entries for other GUIDs or
  rights beyond read, write and execute as POSIX: POSIX has no such thing.
  They stay in the raw attribute (byte for byte, with the flags word of the
  record), and setting a POSIX ACL leaves them where they are.
- Put metadata on the second tier of a Fusion drive (macOS does not either).

### ZFS

Does:

- Reads and writes pools of single disks, mirrors, stripes and RAID-Z1/2/3
  (also degraded), with snapshots, clones, many checksums and compressions,
  quotas and reservations (the space bookkeeping is recounted from the block
  pointers by the tests), POSIX ACLs, and the intent log (replayed).
- Creates datasets (with mountpoint, compression, atime, recordsize, quota,
  reservation and other properties), snapshots (also recursive), clones, and
  destroys datasets and snapshots (also recursive), each in one transaction
  group, from the context menu of the volume tree.
- Enforces hard quotas for writes: `quota`, `refquota`, `reservation`,
  `refreservation`, `filesystem_limit`, `snapshot_limit`, and the user, group
  and project quotas and object quotas (a write over the limit is refused as
  EDQUOT; deleting is always allowed).
- Creates datasets with `casesensitivity`, `normalization` and `utf8only` (the
  names of ASCII files are folded and hashed as the kernel does), long snapshot
  names (50 characters or more, fat ZAP), the `$ORIGIN` of pools that lack it,
  and replays a non-empty intent log before a snapshot, clone or destroy. Dead
  list keys of bookmarks, livelists and user holds are kept: snapshots can be
  held and released, and a held snapshot is marked for deferred destruction
  (destroyed with its last release). Delegated permissions are ignored (the
  writer acts as the owner).
- Reads and writes natively encrypted datasets (AES-128/192/256, CCM and GCM)
  with a passphrase or key, and creates, snapshots, clones and destroys
  datasets below an unlocked encryption root (own key object, wrapped with the
  key of the root). Creates new encryption roots (`encryption=` aes-128/192/256
  in CCM or GCM, `keyformat=` raw, hex or passphrase with a new PBKDF2-HMAC-SHA1
  salt and `pbkdf2iters`, `keylocation=`): new master and HMAC keys, wrapped
  with the key of the secret that the key window asks for. A locked encrypted
  dataset or snapshot is snapshotted and destroyed without its key: the block
  pointers of its dnode blocks and the chain of its intent log lie in the
  clear, so only they are read. The intent log of an unlocked encrypted
  dataset is decrypted and replayed like any other.
- Destroys, snapshots and clones in pools with removed devices: the remap dead
  lists of the datasets move to the snapshot, merge into the next one and go
  with their dataset, and what a destroyed snapshot leaves goes to the pool's
  obsolete list.
- Reads and writes pools with `draid` (the permutation maps of
  `vdev_draid.c`, parity groups, distributed spares; stripes are written
  whole, in group-aligned allocations), expanded RAID-Z vdevs (width by birth
  transaction group, reflow offset and scratch area), removed devices
  (indirect mappings; frees go to the extents the data moved to and into the
  removed vdev's obsolete space map), block cloning (freeing a cloned block
  drops a reference of the block reference table instead), deduplication (the
  legacy table and `fast_dedup`: references and statistics are updated, and
  an unflushed dedup log is merged into the table and emptied), a
  finished `device_rebuild`, replacing and spare nodes (distributed spares
  included) inside RAID-Z and dRAID vdevs (every half is written), and special and dedup vdevs (metadata, small
  blocks up to `special_small_blocks` and the dedup tables are placed by
  class). Redacted blocks read as I/O errors.
- Snapshots, clones and destroys of datasets that carry resume fields
  (`com.delphix:resume_*`, `com.datto:resume_rawok`, which a finished
  `receive -s` leaves behind), redaction bookmarks or `redacted_datasets`
  are written as the kernel does: an interrupted receive (`DS_FLAG_INCONSISTENT`)
  is not snapshotted or written (EBUSY and `dsl_dataset_tryown` in the kernel),
  its resume state (also in the hidden `%recv` child of an incremental receive)
  can be read, and destroying a filesystem destroys its `%recv` child first, frees the
  redaction lists and bookmarks and keeps the feature counts exact.

Does not:

- Write while a RAID-Z expansion, a device rebuild or a device removal is
  still running, or a redacted dataset (the kernel does not own it either).
- Handle anyraid vdevs (refused with the feature name).
- Handle file names that are not ASCII in a dataset with `normalization` other
  than none or `casesensitivity` other than sensitive (the Unicode 5.0 tables
  of the u8 text prep are not reproducible; such names are refused).

### RomFS

Does:

- Reads the `-rom1fs-` format: volume name, super block checksum (sum of the
  32-bit words over the first 512 bytes), the chain of file headers (16-byte
  aligned), folders, regular files, hard links (resolved to their target),
  symbolic links, block and character devices, sockets and FIFOs, with the
  permissions the Linux driver gives them (the executable mark included).
- Counts file headers with a bad checksum and shows it as a warning.

Does not:

- Write (the write switch is refused with the reason: an image is built whole
  by genromfs).

### ReiserFS 3

Does:

- Reads formats 3.5 and 3.6: super block at 64 KiB (and the old 8 KiB place),
  magics `ReIsErFs`, `ReIsEr2Fs` and `ReIsEr3Fs`, the balanced tree (internal
  nodes, leaves, item heads with v1 and v2 keys, stat data v1 and v2,
  directory items found by the r5, TEA and Rupasov hashes, direct and
  indirect items with tails, unformatted nodes, holes), hard links, symbolic
  links, device nodes, files above 4 GiB.
- Reads the extended attributes kept under `.reiserfs_priv` (POSIX ACLs
  through the common ACL code), the immutable and append-only marks.
- Replays the journal in memory (standard and relocated) the way the kernel
  does at mount; the state is shown and a dirty volume says why it cannot be
  written.

Does not:

- Write.
- Replay a journal on a separate device (it lives outside the volume): such a
  volume is refused as dirty unless it was cleanly unmounted.
- Open a volume left in the middle of `reiserfsck --rebuild-tree`.

### Reiser4

Does:

- Reads format40 volumes: master super block at 64 KiB, small and large keys,
  node40 and node41 (CRC-32C checked), internal items, the twig level that
  mixes node pointers and extents, extent40 and tail40 items, simple and
  compound (cde40) directory entries including long names, the stat data extensions
  (light-weight, unix, large times, symbolic link, plugin set, flags, heir),
  hard links, symbolic links, device nodes.
- Applies the journal (wandering logs) in memory and shows the status block.

Does not:

- Write.
- Open cryptcompress files (compressed or encrypted), ctail items, the crypto
  and capabilities stat data extensions (the Linux driver itself returns an
  I/O error for the second), black box items or unknown plugins: they are
  refused with the plugin named.
- Show extended attributes or ACLs: the Reiser4 format has none.

### LUKS

Does:

- Opens LUKS1 and LUKS2 containers (passphrase or key file) and presents the
  file system inside.
- Serpent and Twofish (128/192/256-bit keys, 512-bit XTS keys; the Linux byte
  order of `crypto/serpent_generic.c`) beside AES, in XTS, CBC and ECB with the
  IVs plain, plain64, plain64be, essiv:sha256, benbi and null, for the payload
  and for the key slots of LUKS1 and LUKS2.
- RIPEMD-160 as LUKS1 hash specification and as the LUKS2 KDF, AF and digest
  hash (PBKDF2-HMAC-RIPEMD160, AF diffuse, master key digest).
- LUKS2 segments with dm-integrity: `hmac(sha1)`, `hmac(sha256)`,
  `hmac(sha512)` and `cmac(aes)` over xts, cbc or ctr (`authenc(mac,enc)`),
  `aead` with AES-GCM or AES-CCM (`rfc4309`), `poly1305`
  (`rfc7539(chacha20,poly1305)`, RFC 8439) and `none`, with plain64 or random IVs. Reads check the tag of
  every sector (a mismatch is a read error, never plaintext). Writes follow
  the dm-integrity journal protocol (journal commit, then data and tags, then
  the journal is reset), and a journal a crash left behind is replayed.
  Bitmap mode, recalculation and a journal MAC are read-only.
- LUKS2 volumes in the middle of a reencryption (`reencrypt` key slot): read
  through the old and new segments in the order of the header, the hotzone
  recovered from the checksum, journal, datashift (and datashift-checksum or
  -journal) resilience data as `cryptsetup` does; writing is refused until the
  reencryption is finished, and `none` resilience makes the hotzone unreadable.

Does not:

- Write to a volume that is being reencrypted, to a dm-integrity device in
  bitmap or recalculating state or with a journal MAC, or open dm-integrity
  inline mode (its tags are device metadata that an image does not hold).
- Open integrity types LUKS2 cannot format (`crc32c`, `xxhash64`, `sha256` as
  an integrity type, which `cryptsetup` rejects), `phmac` (needs a protected
  key of the kernel) and AEGIS.
- Open BitLocker, FileVault or VeraCrypt: whole-disk encryption is limited to
  LUKS.

### LVM2

Does:

- Reads LVM2 physical volumes from any source (a disk, a partition, an image,
  the plaintext of a LUKS container): the `LABELONE` label in the first four
  sectors, the `pv_header` with its data and metadata areas, and the circular
  text metadata area (header CRC and text CRC with LVM's initial value
  `0xf597a6cf`, text that wraps around the ring, the committed copy first and
  the precommitted one when its CRC fails). The newest valid copy (highest
  `seqno`) of each volume group wins; a physical volume that holds an older
  copy is reported stale.
- Parses the text format (`vg { id seqno extent_size physical_volumes {}
  logical_volumes { segments } }`) with bounded depth and size.
- Lists the logical volumes of every volume group as volumes of the start page
  (`LVM2 <vg> · <lv> · <file system>`), found over the disks and the files
  beside the first physical volume; opening an image or a partition that is a
  physical volume opens its first logical volume with a file system and lists
  the others in the volume list. The file system inside is opened, read and
  written like any other volume (ext2/3/4, btrfs, XFS, F2FS, ...), also inside
  LUKS in either order.
- Maps the segment types `linear` and `striped` (`stripe_size`, areas that are
  physical volumes or, during a `pvmove`, a logical volume), legacy `mirror`
  (with a disk or core log) and `raid1` (`_rimage_` and `_rmeta_` volumes), and
  thin provisioning: `thin-pool` (`_tdata` and `_tmeta`) and `thin` volumes,
  snapshots and volumes over an external origin.
- Reads thin volumes from the dm-thin metadata (superblock, device details
  tree, two-level mapping tree, data space map; every block checksum is
  checked); a block with no mapping reads as zeros (or from the external
  origin).
- Reads a degraded mirror: a mirror or raid1 with a missing physical volume is
  read from the legs that remain; a raid1 leg that its dm-raid superblock marks
  failed, out of sync or behind is read last.
- Writes data through the logical volume, never LVM or dm-thin metadata: to the
  physical extents (linear, striped), to every leg (mirror, raid1), and on a
  thin volume only into data blocks that already belong to that volume alone
  (mapped, mapped after its last snapshot, and one user in the data space map).
- Maps old-style snapshots (dm-snapshot, persistent store: header, metadata
  areas of `chunk / 16` exceptions, the metadata chunks skipped when data
  chunks are numbered): the snapshot reads its exception chunks from the store
  and the rest from the origin, a snapshot being merged (`merging_store`) is
  read through by its origin, and an invalid one (header `valid` = 0) fails its
  reads and is skipped by the origin. A write to the snapshot, or to the
  origin, makes the exceptions of every snapshot it touches first (the old
  chunk is copied to the store, flushed, then the exception entry is written
  in one sector, the next metadata area being zeroed before the area that
  fills; a store never activated gets area 0 zeroed and then its header), and
  only then writes the data. A write the store has no room for is refused
  before anything is written, where the kernel would invalidate the snapshot.
  Several handles of one volume share the exception table.
- Maps `cache` and `cache-pool` volumes (dm-cache, metadata formats 1 and 2,
  also a cachevol split by `metadata_*` and `data_*`): superblock checksum,
  the mapping dm-array behind its btree, and the dirty state (every valid
  block when the shutdown was not clean, the dirty flag of format 1, the dirty
  bitset of format 2). Reads take mapped blocks from the cache volume (a clean
  one falls back to the origin); a write goes to the cache volume only for a
  dirty block, to the origin then the cache for a clean one, and to the origin
  for an unmapped block, so the cache metadata is never changed.
- Maps `writecache` volumes (dm-writecache superblock and entries: committed
  entries, the higher sequence count winning a duplicated sector, uncommitted
  ones ignored): reads take cached blocks from the entries; a write to a cached
  block merges it with the cached data, writes it to the origin, flushes, then
  frees its entries (older duplicates first), so a crash leaves the old or the
  new block.
- Maps `integrity` volumes (dm-integrity as LVM makes it under raid images,
  with or without `meta_dev`, modes `J`, `D`, `B` and `R`, internal hashes
  crc32c, crc32, crct10dif, md5, sha1, sha224/256/384/512, sha3, ripemd160,
  xxhash64, blake2b and blake2s, the salt of `FIXED_HMAC`, discarded-block
  markers): every block read is checked against its tag (a mismatch is a read
  error), what a crash left in the journal is read as part of the volume, and
  writes go through the journal the way the kernel replays it (journal,
  flush, data and tags, flush, journal reset); a device left dirty in bitmap
  mode has the tags of its dirty regions computed again before the first write.

- Maps VDO (`vdo-pool` and `vdo` segments, dm-vdo): the `vdo` volume is the
  window of the pool's logical space that starts `header_size` sectors and
  `vdo_offset` extents in, over the pool's `_vdata` volume. Reads follow the
  VDO block map (the radix tree of 812-entry pages under 1 to 255 roots,
  geometry versions 4 and 5, super block 12.0, volume 67.0, components 41.0):
  zero blocks, uncompressed blocks and the fragments of packed compressed
  blocks (version 1.0, up to 14 per block, LZ4 block decoder written for this
  and checked like `LZ4_decompress_safe`). A volume that was not shut down
  cleanly is read as the kernel's recovery would leave it, by replaying the
  recovery journal (new format; entries of a torn sector do not count) over
  the block map in memory (the old journal format is read the way a rebuild
  reads it).
- Writes VDO the way dm-vdo makes its changes durable: data to free blocks first; the super block says dirty; recovery
  journal entries (one per changed block, one per block map page allocated,
  new format, heads at the first block of the batch); slab journal blocks with
  the increments and decrements, then the slab summary says dirty; reference
  blocks (all of them for a slab never saved); block map pages (a page new to
  the disk is written twice, uninitialized first); the summary says clean; the
  super block says clean with the journal tail moved. A power cut at any write
  leaves a volume the kernel recovers, and each block holds its old or its new
  content. The deduplication index is not updated and nothing is compressed:
  the index is advisory (the kernel checks every candidate against the data and
  its reference count before sharing a block), so a volume written here only
  misses chances to share space.
- Recovers a VDO volume that was not shut down cleanly (dirty, recovering,
  replaying, read-only, forced rebuild or rebuild for upgrade, a slab left
  dirty in the summary, a recovery journal in the old or a mixed format) when
  it is opened for writing, the way the kernel rebuilds one: the journal
  entries that belong to pages of the tree go into the block map pages, bad
  entries (invalid, outside the slabs, beyond the logical space, a block
  referenced more than 254 times) are removed, the reference counts, the
  usage counters and the slab summary are computed again from the tree, and
  the super block says clean with one more recovery counted. The state is
  "forced rebuild" on disk from the first step to the last, so a power cut
  during the recovery leaves a volume the kernel rebuilds itself.
- Writes compressed fragments: blocks that compress are packed side by side
  (first fit decreasing, 2 to 14 fragments of up to 4060 bytes in one block,
  one reference per fragment); `VdoVolume::discard` unmaps whole blocks and
  zeroes the partial ones; zero blocks map to the zero block.
- Refuses to write a VDO volume only where the kernel itself cannot: a slab
  journal of one block (head and tail in one slot: the kernel drops the head
  when the journal is as long as the ring) or of more than 256 blocks (the
  summary keeps the tail in a `u8`, `tail_block_offset_t`), a tree that
  references one block twice or a block map page that is also data (the
  kernel's rebuild fails there), and a volume whose geometry the kernel
  refuses.

Does not:

- Write when a physical volume is missing, when a physical volume holds older
  metadata than the group, when the group is exported, when a raid1 leg is
  failed or not in sync, or when the thin pool asks for `thin_check` or is at
  another transaction than the LVM metadata says. The volume opens read-only
  and the reason is shown.
- Write a cached block of a cache whose metadata asks for `cache_check`, a
  merging or invalid snapshot, or an integrity volume in recovery mode `R`
  (it keeps no tags); and never give a cache or a writecache a new mapping or
  entry (that would change their metadata).
- Open dm-integrity in inline mode (the tags are in the integrity metadata of
  the disk, which an image does not hold), with a journal MAC, with a keyed
  hash (the key is nowhere on the disk), with a hash this version does not
  know, or never activated (the layout depends on the options of the first
  activation).
- Write a thin block that has no data block yet or that is shared with a
  snapshot (mapped before the last snapshot of the volume, or used by more than
  one mapping): the call fails with `FsError::WriteRefused` and a clear message
  before any byte is written. Giving it a block or copying it first would
  change the dm-thin metadata, a transactional copy-on-write btree whose space
  maps and commit this program does not write, and no `thin_check` exists here
  to judge such a change. Because of this, writes to a file system on a thin
  volume succeed only where the blocks were already provisioned and unshared.
- Update the mirror log or the raid1 write-intent bitmap: a power cut during a
  write can leave the legs different, as it can with any mirror written without
  its log (the kernel resyncs a region only when it was logged dirty).
- Map old-style (`snapshot`) volumes, cache, raid0/4/5/6/10, integrity, writecache and vdo volumes: they are listed as not openable.
- Open a logical volume that itself holds an LVM2 physical volume (nested LVM).
### LVM2: raid0, raid4, raid5, raid6 and raid10 (dm-raid)

Does (this supersedes the "not mapped" items of the LVM2 section above):

- Maps the dm-raid segment types raid0 (`raid0`, `raid0_meta`), raid4, raid5
  (`raid5_la`, `_ra`, `_ls`, `_rs`, `_n`, and `raid5` = `_ls`), raid6 (`raid6_zr`
  = `raid6`, `_nr`, `_nc`, `_ls_6`, `_rs_6`, `_la_6`, `_ra_6`, `_n_6`, `_0_6`) and
  raid10 (`raid10` = `raid10_near`, `raid10_far`, `raid10_offset`, with
  `data_copies`), with the placement of the kernel (`raid0.c`, `raid5.c`,
  `raid10.c`, shared with the md engine). The level, layout (raid10 far sets
  included) and chunk come from the dm-raid superblock (`DmRd`) of the `_rmeta_`
  volumes when there is one (a `raid4` is level 5 `PARITY_0` on some kernels and
  level 4 with the parity last on others; only the superblock says which), else
  from the segment type; `data_offset` (reshape space) is honoured.
- Reads these volumes with devices missing, failed, out of date (older `events`,
  a bit in `failed_devices`, `disk_recovery_offset` not complete, or no
  superblock beside devices that have one): raid4/5 rebuild a chunk from the
  others and P, raid6 from P and Q (one or two devices, md and DDF syndromes),
  raid10 reads another copy; raid0 reads what is on the devices that remain.
- Writes the data of a whole, in-sync, clean volume: to the chunk (raid0), to
  the chunk and every copy (raid10), and to the data chunks and then the
  recomputed parity P (and Q) of each stripe (raid4/5/6, a window of 256 KiB of
  the chunks at a time, the columns read back so the parity is made again from
  the data). Everything is checked before the first byte is written.

Does not:

- Write a raid volume with a device missing, failed, out of date or being
  rebuilt, with an unfinished synchronisation (`array_resync_offset`), with dirty
  bits or an out-of-date write-intent bitmap, without any raid superblock (never
  activated: the parity is not known to be in sync), or whose layout differs from
  its superblock (a conversion is pending): it opens read-only and the reason is
  shown. A raid volume with a conversion or reshape in progress
  (`SB_FLAG_RESHAPE_ACTIVE`, or a device count or level in the superblock that is
  not the volume's) is not opened at all.
- Update the superblocks or the write-intent bitmap of a raid volume: a power cut
  between the data and the parity of a stripe leaves the window Linux md has
  without a journal (the kernel closes it with the bitmap, which is left alone,
  as the raid1 bitmap is).
### Software RAID (mdadm)

Does:

- Finds the members of a Linux md array by their superblock (0.90 at the 64 KiB
  boundary before the end, 1.0 at the end, 1.1 at the start, 1.2 at 4 KiB;
  magic `0xa92b4efc`; a 0.90 member written by a big-endian machine too), on
  disks, partitions and image files beside the one opened, groups them by the
  array UUID and shows the array once in the volume list with its name, level
  and how many devices were found.
- Puts the array together as one device (levels linear, RAID0, RAID1, RAID4,
  RAID5, RAID6 and RAID10) and opens what is inside like any other source: a
  file system, a LUKS container, or the one Linux partition of a partition
  table. Arrays built on arrays (RAID0 of RAID1s) are followed.
- Follows the kernel for the placement: all RAID5/6 layouts (left and right,
  symmetric and asymmetric, parity first and last, the DDF and `_6` ones),
  RAID6 with Q and its generator, RAID10 near, far and offset copies (also
  with far sets), RAID0 with several zones in both the original and the
  alternative multi-zone layout, linear with chunk rounding, per-device data
  offsets and sizes.
- Decides which members count like `md.c`: the freshest update counter, a
  member one update behind is kept (its role taken from the freshest table),
  one further behind is stale, spares, failed and rebuilding devices are left
  out, a replacement never wins over the device it replaces.
- Reads a degraded array: RAID1 and RAID10 from another copy, RAID4/5 from
  parity, RAID6 from P and Q with up to two devices missing; bad blocks listed
  by a member are not read from it. A degraded array that was not closed
  cleanly (RAID4/5/6) is refused, as the kernel does.
- Writes: every mirror, every copy of RAID10, and RAID4/5/6 by stripe (the
  columns touched are read, the new data laid over them and P and Q computed
  again over the same columns), one write at a time. Only a healthy array is
  written: no device missing, clean, all update counters equal, a write-intent
  bitmap without dirty bits (and not stale), no rebuild or replacement, no
  bad blocks. Otherwise the volume opens read-only and the volume information
  and the refusal list the reason. The superblocks and bitmaps of the members
  are never written.

Does not:

- Open an array that is being reshaped, with a write journal, partial parity
  logging, a cluster bitmap (all named in the message), multipath arrays, or
  RAID0 of devices of different sizes with no layout recorded (the kernel
  refuses it too: the format does not say which layout the data has).
- Keep a write-intent log of its own: a power cut in the middle of a RAID4/5/6
  stripe write can leave that stripe's parity stale and, as the superblocks are
  not touched, Linux does not resync it by itself (run `check`/`repair`). The
  mirrors have the same window until the next resync.
- Write to a degraded, dirty or rebuilding array, or change the layout, add or
  remove devices.
