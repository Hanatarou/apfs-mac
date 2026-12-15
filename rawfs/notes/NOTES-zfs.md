# ZFS engine (format name `zfs`) — status notes

Files: `src/fs_zfs*.rs` (comp, dmu, hash, nvlist, pool, space, txg, write, write_dsl, zapw, zpl),
`tests/all/zfs_{common,read,write}.rs`, `tools/make_test_images_zfs.sh`, `tools/judge_zfs.sh`.

## Test evidence (RAWFS_SKIP_RESOURCES=1)
- `cargo test --test all zfs_`: 24 passed, 0 failed, 2 ignored (the judge hooks).
  `cargo test --lib zfs`: 6 passed.
- Reader: every manifest of the Linux-VM pools matches (basic tree 3000+ entries, child
  datasets with recordsize 4K/512/1M, SA/dir xattrs, dnodesize=auto, gang blocks, dedup
  dataset, 9 compressions, 7 checksums, mirror, raidz1/2/3, raidz1 with a member missing,
  mirror with one member, legacy pool v28/ZPL4) and the FreeBSD `zpool create` and
  `makefs -t zfs` pools. Snapshot content is checked against the live manifest (the kernel
  could not list `.zfs/snapshot` while building the fixture, so `basic-snap1.manifest` is empty).
- Writer: round trips with `zdb -e -bcc` after every step on a default-feature pool (log space
  maps), a `zpool create -d` pool (direct space maps), a mirror and a pool with a snapshot
  (dead lists); child dataset writes; a power cut after every single write (`cut_everywhere`,
  zdb accepts every state, each step shows the old or new content); 150 random operations
  against a model; refusals leave images byte-identical (raidz, missing mirror member, ZPL 4,
  encrypted, snapshots, `.zfs`, read-only open); labels marked ACTIVE refuse as Dirty.
- Kernel judge, Linux 6.8 + OpenZFS 2.2 (`tools/judge_zfs.sh`): all four engine-written pools
  import, `scrub -w` reports no errors, every file/owner/mode/link/xattr equals the expected
  manifest, kernel writes + export + re-import + scrub are clean, and the engine plus `zdb -bcc`
  read the kernel's changes back. Result `FAILS=0`.
- Kernel judge, FreeBSD 15.1 / OpenZFS 2.4 (`tools/judge_zfs_fbsd.sh`): two engine-written pools
  import, scrub clean, kernel writes, export, re-import, scrub clean (`FAILS=0`). The FreeBSD
  guest has no python, so file contents were NOT compared there (the Linux judge did that).
- fuzz: 60 rounds of random corruption of a pool image, no panic or hang.
- Not exercised: FreeBSD-written pools being written by the engine; raidz writes (refused);
  extended attributes of FreeBSD pools; ACL bytes against a kernel permission check.

## Reads (implemented)
Labels/uberblock ring (best valid txg), MOS, DSL dirs/datasets (child datasets shown at
their mountpoint under the parent when the mountpoint lies below it), ZPL with SA and old
znodes, micro/fat ZAP, all indirect levels, holes, embedded and gang blocks, symlinks,
hard links, SA and directory xattrs. Checksums fletcher2/4, sha256, sha512/256, skein,
edonr, blake3 (verified). Compression lz4, lzjb, gzip, zle, zstd. Mirror and raidz1/2/3
(one lost column rebuilt from P parity). Snapshots read-only under `/.zfs/snapshot/<name>`
of each dataset (chosen: like the kernel's `.zfs` directory). Encrypted datasets: listed,
Unsupported on access. Dedup: dataset readable (dedup only changes how blocks are shared);
pools with unknown active read-incompatible features (and anyraid) are refused with the
feature name. dRAID (permutation maps from `vdev_draid.c`, group math, distributed spares),
RAID-Z expansion (width by birth txg, reflow offset and scratch area), removed vdevs
(indirect mappings, read through) and redacted blocks (EIO) are read (`fs_zfs_rz.rs`,
`fs_zfs_feat.rs`).

## Writes (implemented, judged as above)
Pools with one top-level disk or mirror vdev, ZPL v5, all active features in
`WRITE_FEATURES`. One txg per operation: data blocks written first, metadata at commit,
flush, uberblock to the next ring slot of all four labels of every member, flush. COW up
to the MOS with exact fill counts, dn_used, DSL dir/dataset used/referenced/unique,
$MOS and root-dir child accounting, dead lists + bpobj (with empty_bpobj refcount) for
blocks a snapshot still holds, space maps (direct) or per-txg log space maps with
unflushed-txg array (log_spacemap), spacemap_histogram refcounts, user/group/project
used ZAPs and dnode accounting flags. The MOS is synced in passes until its own
allocations are stable.
dRAID blocks are written as full stripes in group-aligned allocations. Frees settle in
`fs_zfs_txg_feat.rs`: cloned blocks (BRT) and deduplicated blocks (legacy DDT zap objects and
fast_dedup directory, with the statistics histograms) lose a reference instead of being
freed; frees on removed vdevs go to the extents the data moved to and the obsolete space map
of the removed vdev. Allocation classes: metadata to special vdevs, small file blocks up to
`special_small_blocks` (while the special class is below 75%), dedup tables to dedup vdevs.
Refused (writable() == false, image untouched): missing members beyond the parity, big-endian,
pool not exported (labels ACTIVE: Dirty), checkpoint, an unfinished device rebuild, RAID-Z
expansion or device removal, scrub/removal in progress, a redacted dataset (an unflushed fast_dedup log is merged into the table on the first dedup free; replacing/spare columns get every half),
 unmaintained active feature, pool version other than 28/5000. Per dataset
(WriteRefused): ZPL < 5, encrypted, clones, quota/reservation/refquota/refreservation,
copies > 1, pending ZIL (Dirty), normalization/case-insensitive, snapshots and `.zfs`.
Notes found while testing: ZFS zstd frames have no magic number; SA xattr nvlists carry byte arrays without length prefix and a native size field that libnvpair checks; the top-level vdev ZAP is found through the MOS config (labels may lack it); log space map blocks are sized to their content because blocks are not compressed.
Not written: dir-based xattrs (read-only; new xattrs always go to SA), xattr values
> 32 KiB, compression/embedded/gang blocks (never produced), recordsize > 128K.

## Inode mapping
`Entry.inode` = low 32 bits of the ZPL object number (stable per dataset; the same number
may appear in different datasets).

## What the app must do (not done here: app.rs is out of scope)
`fs_zfs::identify(src, base)` returns pool name/guid, device guid, sibling guids and top
vdev count. Like `btrfs_members`, app.rs should collect every disk whose `identify`
gives the same pool_guid and call `fs_zfs::open_members(Vec<(Box<dyn DiskSource>, u64)>,
writable)`; `fs_zfs::open(src, base, writable)` opens a single-device pool.
disk_probe: the label magic check is enough for ZFS detection.

## Tests
`tests/all/zfs_read.rs` (manifest comparison for every fixture, raidz/mirror, fuzz),
`tests/all/zfs_write.rs` (round trips with zdb after each step, snapshots, refusals with
byte-identical images, power cut at every write with zdb, random stress against a model,
ignored `zfs_judge_prepare`/`zfs_judge_readback` for the kernel judge).

## Plain-disk reads verify checksums (bd)

- A block on a single-disk (non-mirror, non-raidz) vdev used to be returned
  unchecked: `read_vdev` ignored the checksum test for `Vdev::Disk`. A damaged
  or zeroed first copy was passed on, the other copies (ditto) were never
  tried, and the error showed up later as a decompression error. Now the disk
  branch applies the test, `read_physical` falls through to the next copy, and
  the error is "checksum mismatch".
- That exposed SHA-512 (SHA-512/256): ZFS stores its digest bytes raw in the
  four words (host order of the writer), like Skein and BLAKE3, not big-endian
  like SHA-256. `hash::compute` now does that. Kernel-made `k-sha512` data
  verifies; before this the mismatch was invisible.
- Tests: `zfs_reads_the_ditto_copy_of_a_damaged_block`,
  `zfs_zeroed_data_is_a_checksum_error`.
- Not covered: no write test sets `checksum=sha512`, so the writer's SHA-512
  words are only checked through the shared `compute`.
