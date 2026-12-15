# XFS engine notes

Files: `src/fs_xfs.rs` and `src/fs_xfs_*.rs` (alloc, attr, attrw, bmap, btree,
dir, dirw, ialloc, inode, log, sb, trans, util, write), tests
`tests/all/xfs_*.rs`, `tools/make_test_images_xfs.sh`, `tools/judge_xfs.sh`.
Format name: `xfs`. Entry point: `fs_xfs::open(src, base, writable)`.

## Reads

V4 and V5; shortform/block/leaf/node/B-tree directories; local/extent/BMBT
data forks; shortform/leaf/node/remote attributes; local and remote
symlinks; sparse and unwritten extents (read as zeros); hard links; ftype,
finobt, rmapbt, reflink, bigtime, inobtcount, nrext64, sparse inodes,
multiple AGs, any block/directory-block size, 512/4096 sectors.
Unreadable structures return `FsError::Unsupported`/`Corrupt`.
Volumes with an external log, realtime device or metadir are not opened
for reading when the structure cannot be followed (`read_blocker`).

A dirty log is replayed into an in-memory overlay when it holds only buffer
items (this engine's own transactions); the view then equals what log
recovery would give. Logs with other item types (kernel inode items) are
shown raw with a warning. Writes are refused with `FsError::Dirty`.

## Writes (V5 only)

Every operation is one transaction: data goes straight into free blocks,
metadata changes are logged as buffer items in real log records (LSN,
cycle, CRC, split records), then written in place, then an unmount record
makes the log clean again. A cut at any point gives the old state, or the
new one through log recovery. Maintained: AGF/AGI/AGFL, bnobt/cntbt,
inobt/finobt, rmapbt, refcount drop on free, inode and superblock counters,
CRC/LSN/UUID/owner fields, BMBT trees, all directory forms, all attribute
forms. `XfsFs::recover_log` replays our own log in userspace (used by the
tests because xfs_repair cannot replay a log).

Operations: write_from (replace in place, keeps inode, links, xattrs),
make_dir, delete (recursive, one transaction per entry), rename (moves;
**replaces an existing target POSIX-style**, unlike ext4/btrfs engines that
refuse with "already exists"; a directory only replaces an empty directory),
hard_link, symlink, set_permissions, set_owner, protection, attributes.

Known simplifications: directory data blocks are never shrunk or freed;
directories whose multi-block dir blocks are discontiguous are not edited;
new directories are not spread over AGs.

## Refused (read-only open, `WriteRefused`)

V4; shared-bit (reflink-shared writes are handled only for frees); incompat
bits beyond ftype/sparse/meta_uuid/bigtime/nrext64 (needsrepair, parent
pointers, metadir, exchrange, zoned...); unknown compat/ro_compat; log
incompat bits; realtime; external log; quota accounting; ascii-ci;
mkfs in progress; tiny logs. Dirty logs give `FsError::Dirty`. Refusals
leave the image byte-identical (tests).

## Entry.inode (u32)

The inode number if it fits in 32 bits, else
`((ino ^ (ino >> 32)) as u32) | 0x8000_0000` (not reversible; names are
used for lookup).

## Tests and judges (run on this tree)

`RAWFS_SKIP_RESOURCES=1 CARGO_BUILD_JOBS=1 cargo test --test all xfs_`:
31 tests, all passing (the fixture tests need `tools/make_test_images_xfs.sh`,
the judge preparation needs `RAWFS_XFS_JUDGE=prepare`).

- Read: six kernel-made fixtures (v5, v4, 1k blocks/8k dirs, 4kn, nrext64,
  plain) compared entry by entry with the kernel's manifest (type, mode,
  owner, nlink, size, sha256, symlink target, xattrs): 0 differences.
  Fixture `repair -n` clean. Dirty and quota fixtures are refused for writes.
- Round trip: 6 mkfs layouts, many operations, `xfs_repair -n` clean, read back.
- Power cut: every device write cut, our log replayed (`recover_log`),
  `xfs_repair -n` clean, old or new state (write, replace, rename-over,
  delete tree, mkdir+symlink, remote xattr).
- Safety: dirty log, V4, external log, realtime, unknown ro_compat and
  incompat bits, read-only source, full volume; images byte-identical.
- Stress: three random sequences (240 to 360 operations) with a model and
  `xfs_repair -n` every 60 steps; 300 fuzzed images, half with valid CRCs.
- Kernel judge (`tools/judge_xfs.sh`, Linux 6.8 in the VM): 18 images, 18
  passed. For each of six layouts: the clean image, a `-cut` image (change
  committed in the log, not written in place: the kernel replayed it, dmesg
  "Starting recovery / Ending recovery") and a `-torn` image (last log
  sector lost: the kernel discarded it, old state). Each mounted, listed
  and read in full against the manifest (about 1840 entries, 0
  differences), then `xfs_repair -n` clean. The kernel then wrote on the
  clean images (files, xattrs, mv, rm, dirs, reflink copy); the engine read
  that back identically and wrote again, `xfs_repair -n` clean
  (`xfs_judge_readback`).

Not covered: a real partial-sector tear inside our log records beyond the
"last sector lost" case; kernel replay for cut points other than
"committed, not written in place"; filesystems above a few GiB; V4 writes
(refused); extents shared by reflink are read and freed correctly but not
created or split by the writer.

## Directory block in more than one extent (since be)

* The writer rewrites such a block piece by piece (one buffer per extent
  run); the checksum and LSN are stamped over the whole block (`Txn::tgroup`
  groups the pieces; reads inside a transaction see the stamped whole).
* Test `xfs_directory_block_split_across_extents` (V4 and V5): the image
  is made with `xfs_db` (the second half of the first block of a directory
  moves far away), `xfs_repair` rebuilds the free space, then reading,
  adding, deleting and renaming names are judged by `xfs_repair -n`.
  Replay of such a log by the kernel was not tested (no kernel here).
